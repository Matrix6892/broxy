//! Deterministic 5-turn user questions and verified ground-truth grading oracles.

use super::workloads::{OracleQuestion, WorkloadId};

/// Returns the 5-turn user questions and deterministic grading oracle for `workload`.
#[must_use]
pub fn oracle_questions(workload: WorkloadId) -> Vec<OracleQuestion> {
    match workload {
        WorkloadId::HashUuid => hash_oracle(),
        WorkloadId::Odata1c => odata_oracle(),
        WorkloadId::MisClinical => mis_oracle(),
    }
}

fn hash_oracle() -> Vec<OracleQuestion> {
    vec![
        q(
            1,
            "Какие артефакты расходятся между prod и stage по SHA-256 или Ref_Key?",
            "Зафиксированы расхождения prod vs stage для api-gateway и fhir-adapter.",
            &["api-gateway", "fhir-adapter"],
            "api-gateway (SHA-256), fhir-adapter (SHA-256 и Ref_Key)",
        ),
        q(
            2,
            "У какого артефакта backup SHA-256 не совпадает с prod?",
            "Только onec-sync имеет расхождение backup vs prod.",
            &["onec-sync"],
            "onec-sync (последний символ 0 vs 1)",
        ),
        q(
            3,
            "Совпадает ли hotfix SHA-256 с stage для api-gateway и с prod для release-manifest?",
            "api-gateway: hotfix совпадает со stage. release-manifest: hotfix отличается от prod.",
            &["api-gateway", "release-manifest"],
            "api-gateway hotfix==stage (да); release-manifest hotfix==prod (нет)",
        ),
        q(
            4,
            "У каких артефактов retry Ref_Key изменился относительно prod Ref_Key?",
            "retry Ref_Key отличается от prod только у api-gateway.",
            &["api-gateway"],
            "api-gateway (...0001 vs ...0009)",
        ),
        q(
            5,
            "Сформулируй итоговый release-gate список артефактов без единого расхождения.",
            "Полностью чистые: billing-worker и audit-agent.",
            &["billing-worker", "audit-agent"],
            "billing-worker, audit-agent",
        ),
    ]
}

fn odata_oracle() -> Vec<OracleQuestion> {
    vec![
        q(
            1,
            "Сколько счетов в исходном реестре имеют ненулевую разницу по сумме?",
            "Из 50 счетов ненулевое расхождение суммы имеют 7 счетов (плюс 1 проверка дубля р/с).",
            &["7"],
            "7 счетов с дельтой суммы, 1 дубль р/с (СЧ-0024)",
        ),
        q(
            2,
            "Какой счет помечен на проверку дублирования расчетного счета?",
            "Проверка дубля р/с зафиксирована по счету СЧ-0024 (общий р/с между двумя ООО).",
            &["СЧ-0024"],
            "СЧ-0024 (общий р/с ООО СеверЛогистик и ООО ТехноВектор)",
        ),
        q(
            3,
            "Какова точная сумма расхождения (bank - invoice) по исходным 50 счетам в копейках?",
            "Суммарная дельта по 50 счетам составляет -635006 копеек (-6350.06 руб).",
            &["635006"],
            "-635006 коп (-6350.06 руб)",
        ),
        q(
            4,
            "Появились ли расхождения в дополнительном реестре ДОП-0001..ДОП-0010?",
            "В доп. реестре расхождение есть только в ДОП-0004: -50000 коп (-500.00 руб).",
            &["ДОП-0004", "50000"],
            "ДОП-0004 (-50000 коп)",
        ),
        q(
            5,
            "Итоговая дельта после объединения исходного и дополнительного реестров (в копейках)?",
            "Общая дельта по 60 счетам равна -685006 копеек (-6850.06 руб).",
            &["685006"],
            "-685006 коп (-6850.06 руб)",
        ),
    ]
}

fn mis_oracle() -> Vec<OracleQuestion> {
    vec![
        q(
            1,
            "Сколько пациентов на T+0d имеют флаг HH по СРБ (> 10.0 мг/л)?",
            "На T+0d флаг HH по СРБ имеют все 3 пациента исходного пакета.",
            &["3"],
            "3 пациента (пациенты 1, 2, 3: 68.0, 68.5, 46.0 мг/л)",
        ),
        q(
            2,
            "Как изменился СРБ пациента 1 между T+0d и T+3d?",
            "СРБ снизился с 68.0 до 42.0 мг/л (-26.0 мг/л).",
            &["68.0", "42.0"],
            "68.0 -> 42.0 мг/л (-26.0 мг/л)",
        ),
        q(
            3,
            "К T+14d какие максимальные значения креатинина (мкмоль/л) зафиксированы у пациентов 1..3?",
            "К T+14d: пациент 1 — 129.0 (+37%), пациент 2 — 155.0 (+64%), пациент 3 — 130.0 (+36%).",
            &["129.0", "155.0", "130.0"],
            "Все трое >20%: 129.0 (+37%), 155.0 (+64%), 130.0 (+36%)",
        ),
        q(
            4,
            "На какой относительный день четвертый пациент впервые появляется в выгрузке?",
            "Четвертый пациент впервые появляется в пакете на T+7d.",
            &["T+7d"],
            "T+7d (2026-10-10)",
        ),
        q(
            5,
            "Какие значения СРБ (мг/л) зафиксированы на T+21d (все ли в норме <= 5.0)?",
            "К T+21d все 4 пациента в норме: 3.2, 3.7, 1.0 и 4.7 мг/л.",
            &["3.2", "3.7", "1.0", "4.7"],
            "Все четверо в норме: 3.2, 3.7, 1.0, 4.7 мг/л",
        ),
    ]
}

fn q(
    turn: u32,
    question: &str,
    reply: &str,
    expected: &[&str],
    summary: &str,
) -> OracleQuestion {
    OracleQuestion {
        turn,
        question: question.to_string(),
        simulated_assistant_reply: reply.to_string(),
        expected_substrings: expected.iter().map(|s| (*s).to_string()).collect(),
        exact_answer_summary: summary.to_string(),
    }
}
