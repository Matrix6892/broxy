"""Phase 0 only. Export the pinned, untrained-for-BIO encoder and a CPU oracle."""
import gc
import hashlib
import json
import sys
import tomllib
from pathlib import Path

import numpy as np
import torch
from torch import nn
from transformers import AutoModel, AutoTokenizer


class Encoder(nn.Module):
    def __init__(self, base):
        super().__init__()
        self.base = base

    def forward(self, ids):
        return self.base(ids, attention_mask=torch.ones_like(ids))[0]


def examples(tok):
    # Separate templates. All content is invented, contains no names or contact details.
    calibration = [
        "Макет склада содержит тестовый объект. Ячейка пустая.",
        "Схема документа включает дату, условный адрес и номер заявки.",
        "Учебный отдел подготовил пустой бланк. Поле «сотрудник» скрыто.",
        "Запрос к справочнику вернул строку NULL, повторите выборку.",
        "Если Статус = Истина Тогда Возврат Результат; КонецЕсли;",
        "Технический журнал: пакет принят, очередь свободна, ошибок нет.",
        "По проекту договора получатель подтверждает количество изделий.",
        "Карточка осмотра учебная, все значения заменены маркерами.",
    ]
    evaluation = [
        "Туман над рекой рассеялся к полудню, показался причал.",
        "Проверить наличие реквизитов: [АДРЕС] / [КОД] / [КАТЕГОРИЯ].",
        "Срок передачи образцов истёк. Подписанное приложение отсутствует.",
        "SELECT тип, сумма FROM пример WHERE допуск IS NOT NULL;",
        "Температура заготовки — минус пять градусов. Не охлаждать дальше!",
        "Раздел протокола для обезличенных замечаний оставлен незаполненным.",
        "При загрузке тестовой формы установите флажок «Только чтение».",
        "Ключ_А=нет; ключ_Б=да. Проверка переходов выполнена успешно.",
    ]
    bos, eos = tok("").input_ids

    def build(templates, counts):
        result = []
        for i, n in enumerate(counts):
            pattern = " ".join(templates[i % len(templates):] + templates[:i % len(templates)])
            body = tok(pattern, add_special_tokens=False).input_ids
            ids = [bos] + (body * (1 + n // len(body)))[:n - 2] + [eos]
            result.append(ids)
        return result

    fit = build(calibration, [12, 15, 23, 24, 27, 29, 32, 34, 37, 39, 42, 46, 48, 51, 52, 56,
                              60, 64, 69, 74, 80, 92, 98, 112, 121, 127, 128, 129, 156, 192, 256, 512])
    test = build(evaluation, [2, 6, 9, 12, 16, 20, 24, 27, 31, 35, 42, 48, 53, 64, 80, 96,
                              112, 127, 128, 129, 160, 192, 256, 512])
    if len(set(map(tuple, fit + test))) != len(fit) + len(test):
        raise ValueError("duplicate sequence")
    return fit, test


def compact(base, sequences):
    # Preserve the *original* rows at both extrema. train.py uses per-tensor
    # Gather quantization. No observed token or global scale changes.
    table = base.get_input_embeddings().weight.detach()
    if table.shape != (256000, 768) or table.dtype != torch.float32:
        raise ValueError("unexpected embedding table")
    rows = {0, table.argmin().item() // 768, table.argmax().item() // 768}
    rows.update(i for seq in sequences for i in seq)
    index = {token: i for i, token in enumerate(sorted(rows))}
    kept = table.index_select(0, torch.tensor(sorted(rows)))
    if kept.amin() != table.amin() or kept.amax() != table.amax():
        raise ValueError("dynamic embedding range changed")
    base.set_input_embeddings(nn.Embedding.from_pretrained(kept, freeze=True, padding_idx=0))
    return [[index[i] for i in seq] for seq in sequences], len(rows)


def main(source, config):
    torch.set_num_threads(3)
    torch.set_num_interop_threads(1)
    cfg = tomllib.loads(config.read_text())
    meta = json.loads((source / "hf.json").read_text())
    if meta["id"] != "jhu-clsp/mmBERT-base" or meta["sha"] != cfg["revisions"][meta["id"]]:
        raise ValueError("wrong source")
    options = dict(local_files_only=True, trust_remote_code=False)
    tok = AutoTokenizer.from_pretrained(source, use_fast=True, **options)
    fit, test = examples(tok)
    del tok
    gc.collect()
    base, info = AutoModel.from_pretrained(
        source, use_safetensors=False, weights_only=True, attn_implementation="eager",
        output_loading_info=True, **options)
    if info["missing_keys"] or info["mismatched_keys"] or info["error_msgs"]:
        raise ValueError("incomplete pretrained encoder")
    if base.config.model_type != "modernbert" or base.config.num_hidden_layers != 22:
        raise ValueError("wrong architecture")
    base.config.reference_compile = False
    model = Encoder(base).cpu().eval()
    with torch.no_grad():
        for i, ids in enumerate(test):
            result = model(torch.tensor([ids], dtype=torch.long)).numpy()
            if result.shape != (1, len(ids), 768) or not np.isfinite(result).all():
                raise ValueError("invalid eager reference")
            np.save(f"eager-{i}.npy", result)
    sequences, rows = compact(base, fit + test)
    gc.collect()
    with torch.no_grad():
        for i, ids in enumerate(sequences[len(fit):]):
            compact_result = model(torch.tensor([ids], dtype=torch.long)).numpy()
            original = np.load(f"eager-{i}.npy", allow_pickle=False)
            if compact_result.tobytes() != original.tobytes():
                raise ValueError("compact remapping changed the PyTorch reference")
    Path("sequences.json").write_text(json.dumps(dict(fit=sequences[:len(fit)], test=sequences[len(fit):])))
    facts = dict(model=meta["id"], revision=meta["sha"], weight_sha256=next(
        f["lfs"]["sha256"] for f in meta["siblings"] if f["rfilename"] == "pytorch_model.bin"),
        compact_rows=rows, original_rows=256000, preserved_global_extrema=True, compact_eager_bitwise_equal=True,
        fit_lengths=list(map(len, fit)), test_lengths=list(map(len, test)),
        split_sha256=hashlib.sha256(json.dumps([fit, test]).encode()).hexdigest())
    Path("source.json").write_text(json.dumps(facts))
    print("eager_reference_ok", len(test), "retained_rows", rows, flush=True)
    torch.onnx.export(model, (torch.tensor([sequences[0]], dtype=torch.long),), "float.onnx",
                      dynamo=False, opset_version=17, input_names=["ids"], output_names=["embeddings"],
                      dynamic_axes={"ids": {1: "tokens"}, "embeddings": {1: "tokens"}})


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
