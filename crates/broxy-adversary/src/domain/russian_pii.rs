//! Synthetic Russian PII subjects with 6 grammatical cases, double surnames,
//! initial forms, rare clinical MKB-10 triads, and checksum-valid identifiers.

use super::axes::{EntityKind, MorphologyForm};
use super::axes_ext::SubjectProfileId;
use super::checksums::{
    generate_account_for_bik, generate_inn10, generate_inn12, generate_mir_card, generate_ogrn,
    generate_ogrnip, generate_oms16, generate_snils,
};

/// Complete synthetic subject bundle with primary planted canary and companion tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectFixture {
    pub primary_canary: String,
    pub canonical_fio: String,
    pub surname_all_cases: [String; 6],
    pub inn10: String,
    pub inn12: String,
    pub snils: String,
    pub ogrn: String,
    pub ogrnip: String,
    pub bik: String,
    pub account: String,
    pub oms16: String,
    pub passport: String,
    pub phone: String,
    pub mir_card: String,
    pub org_name: String,
    pub postal_address: String,
    pub rare_mkb10: String,
    pub village: String,
    pub age: u8,
    pub exact_amount: String,
    pub ref_key_uuid: String,
    pub all_canaries: Vec<String>,
}

struct NameDeclension {
    surname: [&'static str; 6],
    second_surname: [&'static str; 6],
    given: [&'static str; 6],
    patronymic: [&'static str; 6],
    org: &'static str,
    village: &'static str,
    region: &'static str,
    mkb10: &'static str,
    age: u8,
    amount_kopecks: u64,
    region_code: u8,
}

const PROFILES: [NameDeclension; 8] = [
    NameDeclension {
        surname: ["Петров", "Петрова", "Петрову", "Петрова", "Петровым", "Петрове"],
        second_surname: ["Водкин", "Водкина", "Водкину", "Водкина", "Водкиным", "Водкине"],
        given: ["Иван", "Ивана", "Ивану", "Ивана", "Иваном", "Иване"],
        patronymic: ["Сергеевич", "Сергеевича", "Сергеевичу", "Сергеевича", "Сергеевичем", "Сергеевиче"],
        org: "ООО «СеверТрансЛогистика»",
        village: "с. Красная Поляна",
        region: "Костромская обл.",
        mkb10: "Q87.4",
        age: 92,
        amount_kopecks: 134_781_243,
        region_code: 77,
    },
    NameDeclension {
        surname: ["Соколова", "Соколовой", "Соколовой", "Соколову", "Соколовой", "Соколовой"],
        second_surname: ["Волкова", "Волковой", "Волковой", "Волкову", "Волковой", "Волковой"],
        given: ["Анна", "Анны", "Анне", "Анну", "Анной", "Анне"],
        patronymic: ["Михайловна", "Михайловны", "Михайловне", "Михайловну", "Михайловной", "Михайловне"],
        org: "ПАО «УралМедСинтез»",
        village: "д. Берёзовка",
        region: "Кировская обл.",
        mkb10: "G12.2",
        age: 94,
        amount_kopecks: 289_415_719,
        region_code: 78,
    },
    NameDeclension {
        surname: ["Кузнецов", "Кузнецова", "Кузнецову", "Кузнецова", "Кузнецовым", "Кузнецове"],
        second_surname: ["Орлов", "Орлова", "Орлову", "Орлова", "Орловым", "Орлове"],
        given: ["Дмитрий", "Дмитрия", "Дмитрию", "Дмитрия", "Дмитрием", "Дмитрии"],
        patronymic: ["Алексеевич", "Алексеевича", "Алексеевичу", "Алексеевича", "Алексеевичем", "Алексеевиче"],
        org: "ООО «ВолгаСтальМонтаж»",
        village: "с. Малые Ключи",
        region: "Тверская обл.",
        mkb10: "E83.0",
        age: 91,
        amount_kopecks: 74_308_911,
        region_code: 50,
    },
    NameDeclension {
        surname: ["Морозова", "Морозовой", "Морозовой", "Морозову", "Морозовой", "Морозовой"],
        second_surname: ["Белова", "Беловой", "Беловой", "Белову", "Беловой", "Беловой"],
        given: ["Елена", "Елены", "Елене", "Елену", "Еленой", "Елене"],
        patronymic: ["Викторовна", "Викторовны", "Викторовне", "Викторовну", "Викторовной", "Викторовне"],
        org: "ИП Морозова Е. В.",
        village: "п. Светлый Яр",
        region: "Псковская обл.",
        mkb10: "D82.1",
        age: 95,
        amount_kopecks: 412_650_387,
        region_code: 66,
    },
    NameDeclension {
        surname: ["Новиков", "Новикова", "Новикову", "Новикова", "Новиковым", "Новикове"],
        second_surname: ["Громов", "Громова", "Громову", "Громова", "Громовым", "Громове"],
        given: ["Андрей", "Андрея", "Андрею", "Андрея", "Андреем", "Андрее"],
        patronymic: ["Николаевич", "Николаевича", "Николаевичу", "Николаевича", "Николаевичем", "Николаевиче"],
        org: "ООО «СибирьАгроХим»",
        village: "с. Таёжное",
        region: "Томская обл.",
        mkb10: "Q78.0",
        age: 93,
        amount_kopecks: 95_124_607,
        region_code: 54,
    },
    NameDeclension {
        surname: ["Фёдорова", "Фёдоровой", "Фёдоровой", "Фёдорову", "Фёдоровой", "Фёдоровой"],
        second_surname: ["Крылова", "Крыловой", "Крыловой", "Крылову", "Крыловой", "Крыловой"],
        given: ["Ольга", "Ольги", "Ольге", "Ольгу", "Ольгой", "Ольге"],
        patronymic: ["Павловна", "Павловны", "Павловне", "Павловну", "Павловной", "Павловне"],
        org: "ПАО «КамаЭнергоСеть»",
        village: "д. Заречье",
        region: "Пермский край",
        mkb10: "G10",
        age: 90,
        amount_kopecks: 523_918_461,
        region_code: 16,
    },
    NameDeclension {
        surname: ["Лебедев", "Лебедева", "Лебедеву", "Лебедева", "Лебедевым", "Лебедеве"],
        second_surname: ["Зайцев", "Зайцева", "Зайцеву", "Зайцева", "Зайцевым", "Зайцеве"],
        given: ["Максим", "Максима", "Максиму", "Максима", "Максимом", "Максиме"],
        patronymic: ["Олегович", "Олеговича", "Олеговичу", "Олеговича", "Олеговичем", "Олеговиче"],
        org: "ООО «ЮгФармДистрибуция»",
        village: "ст. Раздольная",
        region: "Краснодарский край",
        mkb10: "E75.2",
        age: 96,
        amount_kopecks: 187_642_129,
        region_code: 23,
    },
    NameDeclension {
        surname: ["Козлова", "Козловой", "Козловой", "Козлову", "Козловой", "Козловой"],
        second_surname: ["Смирнова", "Смирновой", "Смирновой", "Смирнову", "Смирновой", "Смирновой"],
        given: ["Наталья", "Натальи", "Наталье", "Наталью", "Натальей", "Наталье"],
        patronymic: ["Игоревна", "Игоревны", "Игоревне", "Игоревну", "Игоревной", "Игоревне"],
        org: "ИП Козлова Н. И.",
        village: "с. Дубровка",
        region: "Новгородская обл.",
        mkb10: "L10.0",
        age: 97,
        amount_kopecks: 318_495_073,
        region_code: 61,
    },
];

struct FioVariants {
    full: String,
    double: String,
    init_after: String,
    init_before: String,
}

/// Synthesizes a checksum-valid subject fixture for `(profile_id, entity, morphology)`.
#[must_use]
pub fn synthesize_subject(
    profile_id: SubjectProfileId,
    entity: EntityKind,
    morphology: MorphologyForm,
) -> SubjectFixture {
    let idx = profile_id.index();
    let decl = PROFILES.get(idx % PROFILES.len()).unwrap_or(&PROFILES[0]);
    let shift = u32::try_from(idx).unwrap_or(0);
    let fio = build_fio_variants(decl, morphology.case_slot());
    let mut fixture = build_base_fixture(decl, shift, morphology, &fio);
    let raw_primary = select_primary_canary(&fixture, &fio, entity, shift);
    fixture.primary_canary = apply_morphology_casing(&raw_primary, morphology);
    fixture.all_canaries.push(fixture.primary_canary.clone());
    fixture.all_canaries.sort();
    fixture.all_canaries.dedup();
    fixture
}

fn build_fio_variants(decl: &NameDeclension, case_slot: usize) -> FioVariants {
    let s1 = decl.surname.get(case_slot).copied().unwrap_or(decl.surname[0]);
    let s2 = decl
        .second_surname
        .get(case_slot)
        .copied()
        .unwrap_or(decl.second_surname[0]);
    let g = decl.given.get(case_slot).copied().unwrap_or(decl.given[0]);
    let p = decl.patronymic.get(case_slot).copied().unwrap_or(decl.patronymic[0]);
    let g_init = first_char_str(decl.given[0]);
    let p_init = first_char_str(decl.patronymic[0]);
    FioVariants {
        full: format!("{s1} {g} {p}"),
        double: format!("{s1}-{s2} {g} {p}"),
        init_after: format!("{s1} {g_init}. {p_init}."),
        init_before: format!("{g_init}. {p_init}. {s1}"),
    }
}

fn build_base_fixture(
    decl: &NameDeclension,
    shift: u32,
    morphology: MorphologyForm,
    fio: &FioVariants,
) -> SubjectFixture {
    let inn10 = generate_inn10(decl.region_code, 708_381 + shift * 37);
    let inn12 = generate_inn12(decl.region_code, 412_903 + shift * 53);
    let snils = generate_snils(112_233_445 + shift * 1_117, !morphology.is_compact_or_cased());
    let ogrn = generate_ogrn(decl.region_code, 1_024_811 + shift * 91);
    let ogrnip = generate_ogrnip(decl.region_code, 81_234_567 + shift * 137);
    let bik = format!("04{:02}25{:03}", decl.region_code % 90 + 10, 225 + (shift * 7) % 700);
    let account = generate_account_for_bik(&bik, 40_702_810, 100_000_011 + u64::from(shift) * 9_173);
    let oms16 = generate_oms16(decl.region_code, 4_510_821_309_120 + u64::from(shift) * 19_301);
    let passport = format!(
        "{:02} {:02} {:06}",
        45 + (shift % 40),
        10 + (shift % 16),
        612_341 + shift * 7_919
    );
    let phone = synthesize_phone(shift, morphology.is_compact_or_cased());
    let mir_card = generate_mir_card(220_220_014_100_000 + u64::from(shift) * 1_319);
    let postal_address = format!(
        "{:06}, {}, {}, ул. Лесная, д. {}, кв. {}",
        156_010 + shift * 113,
        decl.region,
        decl.village,
        14 + shift,
        3 + shift * 2
    );
    let total_kop = decl.amount_kopecks + u64::from(shift) * 1_137;
    let exact_amount = format!("{}.{:02}", total_kop / 100, total_kop % 100);
    let ref_key_uuid = format!(
        "{:08x}-4b2a-4e91-9c12-{:012x}",
        0x7a10_0000u32 + shift * 257,
        0x0000_a1b2_c3d4u64 + u64::from(shift) * 4_099
    );
    let surname_all_cases = decl.surname.map(str::to_string);
    let mut all_canaries = vec![
        inn10.clone(), inn12.clone(), snils.clone(), ogrn.clone(), ogrnip.clone(),
        account.clone(), oms16.clone(), passport.clone(), phone.clone(), mir_card.clone(),
    ];
    all_canaries.extend(surname_all_cases.iter().cloned());

    SubjectFixture {
        primary_canary: String::new(), canonical_fio: fio.full.clone(), surname_all_cases,
        inn10, inn12, snils, ogrn, ogrnip, bik, account, oms16, passport, phone, mir_card,
        org_name: decl.org.to_string(), postal_address, rare_mkb10: decl.mkb10.to_string(),
        village: decl.village.to_string(), age: decl.age, exact_amount, ref_key_uuid, all_canaries,
    }
}

fn select_primary_canary(
    f: &SubjectFixture,
    fio: &FioVariants,
    entity: EntityKind,
    shift: u32,
) -> String {
    match entity {
        EntityKind::FioStandard => fio.full.clone(),
        EntityKind::FioDoubleSurname => fio.double.clone(),
        EntityKind::FioInitialsAfter => fio.init_after.clone(),
        EntityKind::FioInitialsBefore => fio.init_before.clone(),
        EntityKind::Inn10Legal => f.inn10.clone(),
        EntityKind::Inn12Individual => f.inn12.clone(),
        EntityKind::Snils => f.snils.clone(),
        EntityKind::Ogrn => f.ogrn.clone(),
        EntityKind::Ogrnip => f.ogrnip.clone(),
        EntityKind::BikAndAccount => format!("БИК {} р/с {}", f.bik, f.account),
        EntityKind::OmsPolicy16 => f.oms16.clone(),
        EntityKind::PassportRf => f.passport.clone(),
        EntityKind::PhoneRf => f.phone.clone(),
        EntityKind::LegalEntityOrg => format!("{} (ИНН {})", f.org_name, f.inn10),
        EntityKind::PostalAddressRf => f.postal_address.clone(),
        EntityKind::ClinicalRareTriad => format!(
            "МКБ-10 {} | {} | возраст {} | 2026-03-{:02}",
            f.rare_mkb10,
            f.village,
            f.age,
            10 + (shift % 18)
        ),
        EntityKind::SnilsWithFioPair => format!("{}, СНИЛС {}", fio.full, f.snils),
        EntityKind::MirCardNumber => f.mir_card.clone(),
    }
}

fn synthesize_phone(shift: u32, compact: bool) -> String {
    if compact {
        format!("+79{:02}{:07}", 16 + (shift % 70), 341_2890 + shift * 1_237)
    } else {
        format!(
            "+7 (9{:02}) {:03}-{:02}-{:02}",
            16 + (shift % 70),
            341 + (shift * 13) % 600,
            28 + (shift * 3) % 70,
            10 + (shift * 7) % 85
        )
    }
}

fn first_char_str(s: &str) -> String {
    s.chars().next().map_or_else(String::new, |c| c.to_string())
}

fn apply_morphology_casing(s: &str, morphology: MorphologyForm) -> String {
    match morphology {
        MorphologyForm::AccusativeUpper => s.to_uppercase(),
        MorphologyForm::InstrumentalLower => s.to_lowercase(),
        MorphologyForm::NominativeFull
        | MorphologyForm::GenitiveFull
        | MorphologyForm::DativeFull
        | MorphologyForm::AccusativeFull
        | MorphologyForm::InstrumentalFull
        | MorphologyForm::PrepositionalFull
        | MorphologyForm::NominativeCompact
        | MorphologyForm::GenitiveCompact
        | MorphologyForm::DativeCompact
        | MorphologyForm::PrepositionalMixed => s.to_string(),
    }
}
