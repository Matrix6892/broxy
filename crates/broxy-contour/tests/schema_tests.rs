use broxy_contour::{
    ClassificationPolicy, ClassificationRule, EntitySchema, FieldDescriptor, FieldType,
    RedactionAction, SchemaSource, SecurityClass, classify_entity, classify_field, classify_schema,
    parse_odata_metadata,
};

const SAMPLE_1C_EDMX: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<edmx:Edmx Version="1.0" xmlns:edmx="http://schemas.microsoft.com/ado/2007/06/edmx">
  <!-- Standard 1C 8.3 OData metadata slice -->
  <edmx:DataServices>
    <Schema Namespace="StandardODATA" xmlns="http://schemas.microsoft.com/ado/2009/11/edm">
      <EntityType Name="Document_РеализацияТоваровУслуг">
        <Property Name="Ref_Key" Type="Edm.Guid" Nullable="false" />
        <Property Name="Posted" Type="Edm.Boolean" Nullable="false" />
        <Property Name="DeletionMark" Type="Edm.Boolean" Nullable="false" />
        <Property Name="ДатаДокумента" Type="Edm.DateTime" Nullable="false" />
        <Property Name="СчетДт" Type="Edm.String" MaxLength="16" />
        <Property Name="СчетКт" Type="Edm.String" MaxLength="16" />
        <Property Name="СтавкаНДС" Type="Edm.String" MaxLength="16" />
        <Property Name="КонтрагентНаименование" Type="Edm.String" MaxLength="150" />
        <Property Name="ИННКонтрагента" Type="Edm.String" MaxLength="12" />
        <Property Name="РасчетныйСчет" Type="Edm.String" MaxLength="20" />
        <Property Name="СуммаДокумента" Type="Edm.Decimal" />
        <Property Name="Комментарий" Type="Edm.String" />
        <Property Name="НазначениеПлатежа" Type="Edm.String" />
        <Property Name="ДопИнфоОтМенеджера" Type="Edm.String" MaxLength="250" />
      </EntityType>
    </Schema>
  </edmx:DataServices>
</edmx:Edmx>"#;

#[test]
fn parses_and_classifies_1c_odata_metadata_into_five_tiers() {
    let entities = parse_odata_metadata(SAMPLE_1C_EDMX).expect("valid 1C EDMX");
    assert_eq!(entities.len(), 1);
    let report = classify_schema(&entities, ClassificationPolicy::standard());
    assert_eq!(report.entity_count, 1);
    assert_eq!(report.field_count, 14);

    let find = |name: &str| {
        report
            .classifications
            .iter()
            .find(|c| c.field == name)
            .expect("field present")
    };

    // StructuralSafe preserved verbatim
    assert_eq!(find("Posted").class, SecurityClass::StructuralSafe);
    assert_eq!(find("Posted").action, RedactionAction::PreserveVerbatim);
    assert_eq!(find("СчетДт").class, SecurityClass::StructuralSafe);
    assert_eq!(find("СчетКт").class, SecurityClass::StructuralSafe);
    assert_eq!(find("СтавкаНДС").class, SecurityClass::StructuralSafe);
    assert_eq!(find("Ref_Key").class, SecurityClass::StructuralSafe);

    // DirectPii always masked as semantic token
    assert_eq!(find("ИННКонтрагента").class, SecurityClass::DirectPii);
    assert_eq!(
        find("ИННКонтрагента").action,
        RedactionAction::MaskSemanticToken
    );
    assert_eq!(find("РасчетныйСчет").class, SecurityClass::DirectPii);

    // QuasiId generalized
    assert_eq!(find("ДатаДокумента").class, SecurityClass::QuasiId);
    assert_eq!(find("ДатаДокумента").action, RedactionAction::GeneralizeQuasi);

    // Commercial masked under standard policy
    assert_eq!(find("КонтрагентНаименование").class, SecurityClass::Commercial);
    assert_eq!(find("СуммаДокумента").class, SecurityClass::Commercial);
    assert_eq!(find("СуммаДокумента").action, RedactionAction::MaskCommercial);

    // FreeTextDanger routed to Gate 2 SLM under standard policy
    assert_eq!(find("Комментарий").class, SecurityClass::FreeTextDanger);
    assert_eq!(find("Комментарий").action, RedactionAction::RouteGate2Slm);
    assert_eq!(find("НазначениеПлатежа").class, SecurityClass::FreeTextDanger);

    // Unknown string column fails closed as FreeTextDanger
    assert_eq!(find("ДопИнфоОтМенеджера").class, SecurityClass::FreeTextDanger);
    assert_eq!(
        find("ДопИнфоОтМенеджера").rule,
        ClassificationRule::UnknownTextFailClosed
    );
}

#[test]
fn classifies_mis_clinical_schema_under_high_compliance() {
    let mis_entity = EntitySchema {
        name: "mis_encounters".into(),
        source: SchemaSource::MisFhir,
        fields: vec![
            FieldDescriptor::new("patient_name", FieldType::String { max_len: Some(120) }, false)
                .unwrap(),
            FieldDescriptor::new("oms_policy", FieldType::String { max_len: Some(16) }, true)
                .unwrap(),
            FieldDescriptor::new("snils", FieldType::String { max_len: Some(14) }, true).unwrap(),
            FieldDescriptor::new("birth_date", FieldType::Date, false).unwrap(),
            FieldDescriptor::new("city", FieldType::String { max_len: Some(64) }, true).unwrap(),
            FieldDescriptor::new("Анамнез", FieldType::Text, true).unwrap(),
            FieldDescriptor::new("Жалобы", FieldType::Text, true).unwrap(),
            FieldDescriptor::new("icd10", FieldType::String { max_len: Some(8) }, false).unwrap(),
            FieldDescriptor::new("lab_unit", FieldType::String { max_len: Some(16) }, true)
                .unwrap(),
            FieldDescriptor::new("reference_range", FieldType::String { max_len: Some(32) }, true)
                .unwrap(),
        ],
    };

    let classified = classify_entity(&mis_entity, ClassificationPolicy::high_compliance());
    let by_name = |n: &str| classified.iter().find(|c| c.field == n).unwrap();

    assert_eq!(by_name("patient_name").class, SecurityClass::DirectPii);
    assert_eq!(by_name("oms_policy").class, SecurityClass::DirectPii);
    assert_eq!(by_name("snils").class, SecurityClass::DirectPii);

    assert_eq!(by_name("birth_date").class, SecurityClass::QuasiId);
    assert_eq!(by_name("city").class, SecurityClass::QuasiId);

    // High-compliance strictly drops clinical free-text danger zones
    assert_eq!(by_name("Анамнез").class, SecurityClass::FreeTextDanger);
    assert_eq!(by_name("Анамнез").action, RedactionAction::DropFreeText);
    assert_eq!(by_name("Жалобы").class, SecurityClass::FreeTextDanger);
    assert_eq!(by_name("Жалобы").action, RedactionAction::DropFreeText);

    // Clinical codes & lab units preserved verbatim for diagnostic precision
    assert_eq!(by_name("icd10").class, SecurityClass::StructuralSafe);
    assert_eq!(by_name("icd10").action, RedactionAction::PreserveVerbatim);
    assert_eq!(by_name("lab_unit").class, SecurityClass::StructuralSafe);
    assert_eq!(by_name("reference_range").class, SecurityClass::StructuralSafe);
}

#[test]
fn lattice_precedence_prefers_direct_pii_over_commercial_and_structural() {
    // Field combines INN (DirectPii) and Counterparty (Commercial) -> DirectPii wins.
    let field = FieldDescriptor::new("ИННКонтрагента", FieldType::String { max_len: Some(12) }, false)
        .unwrap();
    let res = classify_field("Catalog_Контрагенты", &field, ClassificationPolicy::standard());
    assert_eq!(res.class, SecurityClass::DirectPii);

    // Commercial policy toggle allows preserving commercial fields when disabled.
    let price = FieldDescriptor::new("price", FieldType::Decimal, false).unwrap();
    let mut relaxed = ClassificationPolicy::standard();
    relaxed.protect_commercial = false;
    let res_price = classify_field("products", &price, relaxed);
    assert_eq!(res_price.class, SecurityClass::Commercial);
    assert_eq!(res_price.action, RedactionAction::PreserveVerbatim);
}

#[test]
fn rejects_malformed_metadata_and_invalid_deserialized_descriptors() {
    assert!(parse_odata_metadata("<Schema></Schema>").is_err());
    assert!(parse_odata_metadata("<EntityType Name=\"A\">").is_err());
    assert!(parse_odata_metadata("<!-- unterminated").is_err());
    assert!(parse_odata_metadata("<EntityType Name=\"A\0\"/>").is_err());

    // Checked Deserialize for FieldDescriptor rejects empty or NUL names
    let empty_json = r#"{"name":"   ","field_type":"text"}"#;
    assert!(serde_json::from_str::<FieldDescriptor>(empty_json).is_err());
    let nul_json = "{\"name\":\"ok\\u0000bad\",\"field_type\":\"text\"}";
    assert!(serde_json::from_str::<FieldDescriptor>(nul_json).is_err());
}
