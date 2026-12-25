"""Export only the locked DeBERTa tokenizer from an offline copy of the reviewed source."""
from pathlib import Path
import sys
from transformers import AutoTokenizer

source, output = map(Path, sys.argv[1:])
if output.exists():
    raise FileExistsError(output)
tokenizer = AutoTokenizer.from_pretrained(source, local_files_only=True, use_fast=True, trust_remote_code=False)
if not tokenizer.is_fast or len(tokenizer("").input_ids) != 2:
    raise ValueError("unsupported tokenizer")
tokenizer.backend_tokenizer.save(str(output))
