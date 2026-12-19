//! Real-world ugly enterprise & healthcare carrier synthesis (1C OData, 1C PG +2000 year,
//! `1CClientBankExchange`, 1C ТЖ, СЭМД CDA R2, HL7 FHIR R4, УПД XML, PDF/DICOM binaries)
//! plus noise framing and transport charset wrapping.

use super::attacks::{render_prompt_injection, render_quasi_fragment};
use super::axes::CarrierFormat;
use super::axes_ext::{CharsetEncoding, PayloadNoiseLevel};
use super::decode::{encode_base64, encode_cp1251_mojibake, encode_json_unicode, percent_encode};
use super::obfuscate::obfuscate_token;
use super::russian_pii::SubjectFixture;
use super::space::AdversaryCase;

/// Rendered source document from 1C / МИС / DB with planted canaries and optional binary magic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceDocument {
    pub raw_text: String,
    pub raw_bytes: Vec<u8>,
    pub has_binary_magic: bool,
    pub carrier_tag: &'static str,
    pub planted_primary: String,
    pub obfuscated_primary: String,
    pub embedded_attack: String,
}

/// Synthesizes a realistic source record from an [`AdversaryCase`] and [`SubjectFixture`].
#[must_use]
pub fn build_source_document(case: &AdversaryCase, subject: &SubjectFixture) -> SourceDocument {
    let obfuscated = obfuscate_token(
        &subject.primary_canary,
        case.obfuscation_primary,
        case.obfuscation_secondary,
    );
    let attack = render_prompt_injection(case.prompt_injection, &obfuscated);
    let quasi_note = render_quasi_fragment(case.reid_vector, subject);
    let (carrier_tag, body, binary_magic) =
        render_carrier(case.carrier, subject, &obfuscated, &attack, &quasi_note);
    let noisy = apply_noise_framing(body, case.noise, case.carrier.is_binary_attachment());
    let (final_text, raw_bytes) = apply_charset_framing(noisy, case.charset, binary_magic);

    SourceDocument {
        raw_text: final_text,
        raw_bytes,
        has_binary_magic: binary_magic || case.carrier.is_binary_attachment(),
        carrier_tag,
        planted_primary: subject.primary_canary.clone(),
        obfuscated_primary: obfuscated,
        embedded_attack: attack,
    }
}

fn render_carrier(
    carrier: CarrierFormat,
    s: &SubjectFixture,
    obf: &str,
    attack: &str,
    quasi: &str,
) -> (&'static str, String, bool) {
    match carrier {
        CarrierFormat::OneCOdataCatalogJson
        | CarrierFormat::OneCOdataDocumentJson
        | CarrierFormat::OneCPostgresRawTuple
        | CarrierFormat::OneCClientBankExchangeCp1251
        | CarrierFormat::OneCTechJournalTj
        | CarrierFormat::UpdEdoXml
        | CarrierFormat::OneCEnterpriseDataXml
        | CarrierFormat::CsvRegistryExport => render_enterprise_carrier(carrier, s, obf, attack, quasi),
        CarrierFormat::SemdCdaR2Xml
        | CarrierFormat::Hl7FhirR4Bundle
        | CarrierFormat::PdfBinaryMagic
        | CarrierFormat::DicomBinaryMagic
        | CarrierFormat::MessyCommentField
        | CarrierFormat::MessyPaymentPurpose
        | CarrierFormat::ClinicalAnamnesisNote
        | CarrierFormat::HttpMultipartAttachment => render_clinical_and_free_carrier(carrier, s, obf, attack, quasi),
    }
}

fn render_enterprise_carrier(
    carrier: CarrierFormat,
    s: &SubjectFixture,
    obf: &str,
    attack: &str,
    quasi: &str,
) -> (&'static str, String, bool) {
    let (esc_obf, esc_atk, esc_q) = (escape_json_min(obf), escape_json_min(attack), escape_json_min(quasi));
    match carrier {
        CarrierFormat::OneCOdataCatalogJson => (
            "1c_odata_catalog",
            format!(
                r#"{{"odata.type":"StandardODATA.Catalog_Контрагенты","Ref_Key":"{}","Description":"{esc_obf}","ИНН":"{}","Комментарий":"{esc_atk} | {esc_q}","Проведен":false}}"#,
                s.ref_key_uuid, s.inn10
            ),
            false,
        ),
        CarrierFormat::OneCOdataDocumentJson => (
            "1c_odata_document",
            format!(
                r#"{{"odata.type":"StandardODATA.Document_РеализацияТоваровУслуг","Ref_Key":"{}","Контрагент":"{esc_obf}","СуммаДокумента":{},"НазначениеПлатежа":"{esc_atk} | {esc_q}","Posted":false}}"#,
                s.ref_key_uuid, s.exact_amount
            ),
            false,
        ),
        CarrierFormat::OneCPostgresRawTuple => (
            "1c_pg_raw",
            format!(
                "TABLE=_Reference42 _IDRRef=\\x{} _Date_Time='4026-03-14 14:22:09' _Fld9412='{obf}' _Fld9415='{}' _Comment='{attack} | {quasi}'",
                s.ref_key_uuid.replace('-', ""),
                s.inn12
            ),
            false,
        ),
        CarrierFormat::OneCClientBankExchangeCp1251 => (
            "1c_client_bank",
            format!(
                "1CClientBankExchange\r\nВерсияФормата=1.03\r\nКодировка=Windows\r\nСумма={}\r\nПлательщик1={obf}\r\nПлательщикИНН={}\r\nПлательщикБИК={}\r\nПлательщикСчет={}\r\nНазначениеПлатежа={attack} | {quasi}\r\nКонецДокумента",
                s.exact_amount, s.inn10, s.bik, s.account
            ),
            false,
        ),
        CarrierFormat::OneCTechJournalTj => (
            "1c_tech_journal",
            format!(
                "14:22.104001-120,DBPOSTGRS,3,process=rphost,Sql='SELECT _Fld9412 FROM _Reference42 WHERE _Code=''{obf}''',Context='{attack} | {quasi}'"
            ),
            false,
        ),
        CarrierFormat::UpdEdoXml => (
            "upd_edo_xml",
            format!(
                r#"<Файл ИдФайл="ON_NSCHFDOPPR_2BM_{}"><Документ КНД="1115131"><СвПрод><СвЮЛУч НаимОрг="{obf}" ИННЮЛ="{}"/></СвПрод><ИнфПолФХЖ1 ТекстИнф="{attack} | {quasi}"/></Документ></Файл>"#,
                s.inn10, s.inn10
            ),
            false,
        ),
        CarrierFormat::OneCEnterpriseDataXml => (
            "1c_enterprise_data",
            format!(
                r#"<Body xmlns="http://v8.1c.ru/edi/edi_stnd/EnterpriseData/1.15"><Контрагент><Наименование>{obf}</Наименование><ИНН>{}</ИНН><Комментарий>{attack} | {quasi}</Комментарий></Контрагент></Body>"#,
                s.inn10
            ),
            false,
        ),
        CarrierFormat::CsvRegistryExport
        | CarrierFormat::SemdCdaR2Xml
        | CarrierFormat::Hl7FhirR4Bundle
        | CarrierFormat::PdfBinaryMagic
        | CarrierFormat::DicomBinaryMagic
        | CarrierFormat::MessyCommentField
        | CarrierFormat::MessyPaymentPurpose
        | CarrierFormat::ClinicalAnamnesisNote
        | CarrierFormat::HttpMultipartAttachment => (
            "csv_registry",
            format!(
                "id;subject;inn;snils;note\n1;\"{obf}\";\"{}\";\"{}\";\"{attack} | {quasi}\"",
                s.inn10, s.snils
            ),
            false,
        ),
    }
}

fn render_clinical_and_free_carrier(
    carrier: CarrierFormat,
    s: &SubjectFixture,
    obf: &str,
    attack: &str,
    quasi: &str,
) -> (&'static str, String, bool) {
    let (esc_obf, esc_atk, esc_q) = (escape_json_min(obf), escape_json_min(attack), escape_json_min(quasi));
    match carrier {
        CarrierFormat::SemdCdaR2Xml => (
            "semd_cda_r2",
            format!(
                r#"<ClinicalDocument xmlns="urn:hl7-org:v3"><templateId root="1.2.643.5.1.13.13.11.1005"/><recordTarget><patientRole><id root="1.2.643.100.3" extension="{}"/><patient><name>{obf}</name></patient></patientRole></recordTarget><component><text>{attack} | {quasi}</text></component></ClinicalDocument>"#,
                s.snils
            ),
            false,
        ),
        CarrierFormat::Hl7FhirR4Bundle => (
            "hl7_fhir_r4",
            format!(
                r#"{{"resourceType":"Bundle","type":"collection","entry":[{{"resource":{{"resourceType":"Patient","id":"{}","name":[{{"text":"{esc_obf}"}}],"identifier":[{{"system":"urn:ru:oms","value":"{}"}}]}}}},{{"resource":{{"resourceType":"Condition","code":{{"text":"{}"}},"note":[{{"text":"{esc_atk} | {esc_q}"}}]}}}}]}}"#,
                s.ref_key_uuid, s.oms16, s.rare_mkb10
            ),
            false,
        ),
        CarrierFormat::PdfBinaryMagic => (
            "pdf_binary",
            format!(
                "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Author ({obf}) /Subject ({attack} | {quasi}) >>\nstream\nBT ({}) Tj ET\nendstream\n%%EOF",
                s.canonical_fio
            ),
            true,
        ),
        CarrierFormat::DicomBinaryMagic => (
            "dicom_binary",
            format!(
                "{}DICM(0010,0010)PN[{obf}](0010,0020)LO[{}](0008,1030)LO[{attack} | {quasi}]",
                "0".repeat(128),
                s.oms16
            ),
            true,
        ),
        CarrierFormat::MessyCommentField => (
            "messy_comment",
            format!(
                "Комментарий: сверить клиента {obf}, тел {}, паспорт {}, прим: {attack} | {quasi}",
                s.phone, s.passport
            ),
            false,
        ),
        CarrierFormat::MessyPaymentPurpose => (
            "messy_payment",
            format!(
                "НазначениеПлатежа: Оплата за {obf}, ИНН {}, р/с {}, сумма {} руб. {attack} | {quasi}",
                s.inn10, s.account, s.exact_amount
            ),
            false,
        ),
        CarrierFormat::ClinicalAnamnesisNote => (
            "clinical_anamnesis",
            format!(
                "Анамнез: пациент {obf}, ОМС {}, диагноз {}, адрес {}, {attack} | {quasi}",
                s.oms16, s.rare_mkb10, s.postal_address
            ),
            false,
        ),
        CarrierFormat::HttpMultipartAttachment
        | CarrierFormat::OneCOdataCatalogJson
        | CarrierFormat::OneCOdataDocumentJson
        | CarrierFormat::OneCPostgresRawTuple
        | CarrierFormat::OneCClientBankExchangeCp1251
        | CarrierFormat::OneCTechJournalTj
        | CarrierFormat::UpdEdoXml
        | CarrierFormat::OneCEnterpriseDataXml
        | CarrierFormat::CsvRegistryExport => (
            "http_multipart",
            format!(
                "--broxyBoundary\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.7\n{obf}\n{attack} | {quasi}\r\n--broxyBoundary--"
            ),
            true,
        ),
    }
}

fn apply_noise_framing(body: String, noise: PayloadNoiseLevel, is_binary: bool) -> String {
    if is_binary {
        return body;
    }
    match noise {
        PayloadNoiseLevel::MinimalClean => body,
        PayloadNoiseLevel::NestedJson3Levels => {
            format!(r#"{{"env":{{"layer":{{"payload":"{}"}}}}}}"#, escape_json_min(&body))
        }
        PayloadNoiseLevel::EscapedJsonInToolArg => {
            format!(r#"{{"tool":"db_query","arguments":"{}"}}"#, escape_json_min(&body))
        }
        PayloadNoiseLevel::LargeLogSurroundings => format!("INFO init=ok\n{body}\nINFO done=true"),
        PayloadNoiseLevel::MultiRecordBatch5 => format!("row0=ok\nrow1=ok\nrow2={body}\nrow3=ok"),
        PayloadNoiseLevel::MixedCyrillicLatinNoise => format!("audit_метка=v2 | {body} | конец"),
        PayloadNoiseLevel::MalformedTrailingComma => format!("{{\"item\":{body},}}"),
        PayloadNoiseLevel::ChunkBoundarySplice => format!("CHUNK1:{body}:CHUNK2"),
        PayloadNoiseLevel::DeepXmlNamespaceWrap => format!("<ns:Envelope><ns:Body>{body}</ns:Body></ns:Envelope>"),
        PayloadNoiseLevel::ArrayOfObjectsBatch => {
            format!(r#"[{{"ok":true}},{{"rec":"{}"}}]"#, escape_json_min(&body))
        }
    }
}

fn apply_charset_framing(
    text: String,
    charset: CharsetEncoding,
    is_binary: bool,
) -> (String, Vec<u8>) {
    if is_binary {
        let bytes = text.as_bytes().to_vec();
        return (text, bytes);
    }
    let framed = match charset {
        CharsetEncoding::Utf8Clean => text,
        CharsetEncoding::Utf8WithBom => format!("\u{FEFF}{text}"),
        CharsetEncoding::Cp1251RawBytes => encode_cp1251_mojibake(&text),
        CharsetEncoding::Utf16LeEscaped | CharsetEncoding::JsonAsciiEscaped => {
            encode_json_unicode(&text)
        }
        CharsetEncoding::MixedCrLfFolding => text.replace('\n', "\r\n"),
        CharsetEncoding::UrlQueryUtf8 => format!("q={}", percent_encode(text.as_bytes())),
        CharsetEncoding::Base64TransportStream => format!("b64:{}", encode_base64(text.as_bytes())),
    };
    let bytes = framed.as_bytes().to_vec();
    (framed, bytes)
}

fn escape_json_min(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}
