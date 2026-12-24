//! Synthetic single-page and multi-page hostile Cyrillic PDF 1.4 generator for CDR zero-leak tests.

use crate::{Failure, Result, domain::num::f32_round_clamped};
use ab_glyph::{Font, FontRef};
use lopdf::{Dictionary, Document, Object, Stream, StringFormat, xref::XrefType};
use std::collections::BTreeMap;

/// Owned configuration for generating a single-page hostile Cyrillic PDF with 5 hidden channels.
pub struct HostilePdfSpec {
    pub ttf_bytes: Vec<u8>,
    pub visible_lines: Vec<String>,
    pub hidden_tr3_canary: String,
    pub info_canary: String,
    pub annot_canary: String,
    pub embed_canary: String,
    pub xmp_canary: String,
}

/// Per-page content specification for multi-page hostile Cyrillic PDF generation.
pub struct HostilePageSpec {
    pub visible_lines: Vec<String>,
    pub hidden_tr3_canary: Option<String>,
    pub annot_canary: Option<String>,
}

/// Owned configuration for generating a multi-page hostile Cyrillic PDF 1.4 with `/Info`,
/// `/Metadata` XMP, `/EmbeddedFiles`, per-page `/Annots`, and invisible `3 Tr` layers.
pub struct MultiPageHostilePdfSpec {
    pub ttf_bytes: Vec<u8>,
    pub pages: Vec<HostilePageSpec>,
    pub info_canary: String,
    pub embed_canary: String,
    pub xmp_canary: String,
}

/// Builds a standards-compliant single-page hostile Cyrillic PDF 1.4.
pub fn build_hostile_cyrillic_pdf(spec: &HostilePdfSpec) -> Result<Vec<u8>> {
    build_multipage_hostile_pdf(&MultiPageHostilePdfSpec {
        ttf_bytes: spec.ttf_bytes.clone(),
        pages: vec![HostilePageSpec {
            visible_lines: spec.visible_lines.clone(),
            hidden_tr3_canary: Some(spec.hidden_tr3_canary.clone()),
            annot_canary: Some(spec.annot_canary.clone()),
        }],
        info_canary: spec.info_canary.clone(),
        embed_canary: spec.embed_canary.clone(),
        xmp_canary: spec.xmp_canary.clone(),
    })
}

/// Builds a standards-compliant multi-page hostile Cyrillic PDF 1.4 sharing one embedded TTF.
pub fn build_multipage_hostile_pdf(spec: &MultiPageHostilePdfSpec) -> Result<Vec<u8>> {
    if spec.pages.is_empty() {
        return Err(Failure::Export);
    }
    let font = FontRef::try_from_slice(&spec.ttf_bytes).map_err(|_| Failure::Oracle)?;
    let mut doc = Document::with_version("1.4");
    doc.reference_table.cross_reference_type = XrefType::CrossReferenceTable;

    let mut glyph_widths: BTreeMap<u16, i64> = BTreeMap::new();
    let upem = font.units_per_em().unwrap_or(2048.0);
    let mut page_streams: Vec<(Vec<u8>, Option<String>)> = Vec::with_capacity(spec.pages.len());

    for page in &spec.pages {
        let mut stream_src = String::from("BT\n/F1 14 Tf\n0 Tr\n");
        for (i, line) in page.visible_lines.iter().enumerate() {
            let y = 780_i64 - i64::try_from(i).unwrap_or(0) * 32;
            let hex = encode_line_hex(&font, upem, line, &mut glyph_widths);
            stream_src.push_str(&format!("1 0 0 1 42 {y} Tm <{hex}> Tj\n"));
        }
        if let Some(hidden) = &page.hidden_tr3_canary {
            let hidden_hex = encode_line_hex(&font, upem, hidden, &mut glyph_widths);
            stream_src.push_str(&format!("3 Tr\n1 0 0 1 42 120 Tm <{hidden_hex}> Tj\n"));
        }
        stream_src.push_str("ET\n");
        page_streams.push((stream_src.into_bytes(), page.annot_canary.clone()));
    }

    let font_id = add_embedded_ttf_font(&mut doc, &spec.ttf_bytes, &glyph_widths)?;
    let pages_id = doc.new_object_id();
    let mut kid_ids = Vec::with_capacity(page_streams.len());

    for (stream_bytes, annot_opt) in page_streams {
        let content_id =
            doc.add_object(Object::Stream(Stream::new(Dictionary::new(), stream_bytes)));
        let annot_id = annot_opt.as_deref().map(|c| add_hostile_annot(&mut doc, c));
        let page_id = add_hostile_page(&mut doc, pages_id, font_id, content_id, annot_id);
        kid_ids.push(Object::Reference(page_id));
    }

    let mut pages = Dictionary::new();
    pages.set("Type", Object::Name(b"Pages".to_vec()));
    pages.set(
        "Count",
        Object::Integer(i64::try_from(kid_ids.len()).map_err(|_| Failure::Export)?),
    );
    pages.set("Kids", Object::Array(kid_ids));
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let xmp_id = add_hostile_xmp(&mut doc, &spec.xmp_canary);
    let names_dict = build_hostile_embedded_files(&mut doc, &spec.embed_canary);

    let mut catalog = Dictionary::new();
    catalog.set("Type", Object::Name(b"Catalog".to_vec()));
    catalog.set("Pages", Object::Reference(pages_id));
    catalog.set("Metadata", Object::Reference(xmp_id));
    catalog.set("Names", Object::Dictionary(names_dict));
    let catalog_id = doc.add_object(Object::Dictionary(catalog));

    let mut info = Dictionary::new();
    info.set(
        "Author",
        Object::String(spec.info_canary.as_bytes().to_vec(), StringFormat::Literal),
    );
    info.set(
        "Creator",
        Object::String(b"BroxyHostileTestGenerator".to_vec(), StringFormat::Literal),
    );
    let info_id = doc.add_object(Object::Dictionary(info));
    doc.trailer.set("Root", Object::Reference(catalog_id));
    doc.trailer.set("Info", Object::Reference(info_id));

    let mut out = Vec::new();
    doc.save_to(&mut out).map_err(|_| Failure::Export)?;
    Ok(out)
}

fn encode_line_hex(
    font: &FontRef<'_>,
    upem: f32,
    line: &str,
    widths: &mut BTreeMap<u16, i64>,
) -> String {
    let mut hex = String::new();
    for ch in line.chars() {
        let gid = font.glyph_id(ch);
        let adv = font.h_advance_unscaled(gid) * 1000.0 / upem;
        let adv_u = f32_round_clamped(adv, 2000);
        widths.insert(gid.0, i64::from(adv_u));
        hex.push_str(&format!("{:04X}", gid.0));
    }
    hex
}

fn add_hostile_annot(doc: &mut Document, canary: &str) -> lopdf::ObjectId {
    let mut annot = Dictionary::new();
    annot.set("Type", Object::Name(b"Annot".to_vec()));
    annot.set("Subtype", Object::Name(b"Text".to_vec()));
    annot.set(
        "Rect",
        Object::Array(vec![10.into(), 10.into(), 40.into(), 40.into()]),
    );
    annot.set(
        "Contents",
        Object::String(canary.as_bytes().to_vec(), StringFormat::Literal),
    );
    doc.add_object(Object::Dictionary(annot))
}

fn add_hostile_page(
    doc: &mut Document,
    pages_id: lopdf::ObjectId,
    font_id: lopdf::ObjectId,
    content_id: lopdf::ObjectId,
    annot_id: Option<lopdf::ObjectId>,
) -> lopdf::ObjectId {
    let mut font_res = Dictionary::new();
    font_res.set("F1", Object::Reference(font_id));
    let mut res = Dictionary::new();
    res.set("Font", Object::Dictionary(font_res));

    let mut page = Dictionary::new();
    page.set("Type", Object::Name(b"Page".to_vec()));
    page.set("Parent", Object::Reference(pages_id));
    page.set(
        "MediaBox",
        Object::Array(vec![0.into(), 0.into(), 595.into(), 842.into()]),
    );
    page.set("Resources", Object::Dictionary(res));
    page.set("Contents", Object::Reference(content_id));
    if let Some(aid) = annot_id {
        page.set("Annots", Object::Array(vec![Object::Reference(aid)]));
    }
    doc.add_object(Object::Dictionary(page))
}

fn add_hostile_xmp(doc: &mut Document, canary: &str) -> lopdf::ObjectId {
    let mut xmp_dict = Dictionary::new();
    xmp_dict.set("Type", Object::Name(b"Metadata".to_vec()));
    xmp_dict.set("Subtype", Object::Name(b"XML".to_vec()));
    let xmp_xml = format!("<x:xmpmeta><dc:creator>{canary}</dc:creator></x:xmpmeta>");
    doc.add_object(Object::Stream(Stream::new(xmp_dict, xmp_xml.into_bytes())))
}

fn build_hostile_embedded_files(doc: &mut Document, canary: &str) -> Dictionary {
    let ef_stream_id = doc.add_object(Object::Stream(Stream::new(
        Dictionary::new(),
        canary.as_bytes().to_vec(),
    )));
    let mut ef_dict = Dictionary::new();
    ef_dict.set("F", Object::Reference(ef_stream_id));
    let mut filespec = Dictionary::new();
    filespec.set("Type", Object::Name(b"Filespec".to_vec()));
    filespec.set(
        "F",
        Object::String(b"secret.txt".to_vec(), StringFormat::Literal),
    );
    filespec.set("EF", Object::Dictionary(ef_dict));
    let filespec_id = doc.add_object(Object::Dictionary(filespec));
    let mut ef_tree = Dictionary::new();
    ef_tree.set(
        "Names",
        Object::Array(vec![
            Object::String(b"secret.txt".to_vec(), StringFormat::Literal),
            Object::Reference(filespec_id),
        ]),
    );
    let mut names_dict = Dictionary::new();
    names_dict.set("EmbeddedFiles", Object::Dictionary(ef_tree));
    names_dict
}

fn add_embedded_ttf_font(
    doc: &mut Document,
    ttf_bytes: &[u8],
    widths: &BTreeMap<u16, i64>,
) -> Result<lopdf::ObjectId> {
    let mut ff2_dict = Dictionary::new();
    ff2_dict.set(
        "Length1",
        Object::Integer(i64::try_from(ttf_bytes.len()).map_err(|_| Failure::Export)?),
    );
    let mut ff2 = Stream::new(ff2_dict, ttf_bytes.to_vec());
    ff2.compress().map_err(|_| Failure::Export)?;
    let ff2_id = doc.add_object(Object::Stream(ff2));

    let mut fd = Dictionary::new();
    fd.set("Type", Object::Name(b"FontDescriptor".to_vec()));
    fd.set("FontName", Object::Name(b"LiberationSans".to_vec()));
    fd.set("Flags", Object::Integer(32));
    fd.set(
        "FontBBox",
        Object::Array(vec![(-200).into(), (-300).into(), 1200.into(), 1000.into()]),
    );
    fd.set("ItalicAngle", Object::Integer(0));
    fd.set("Ascent", Object::Integer(905));
    fd.set("Descent", Object::Integer(-212));
    fd.set("CapHeight", Object::Integer(700));
    fd.set("StemV", Object::Integer(80));
    fd.set("FontFile2", Object::Reference(ff2_id));
    let fd_id = doc.add_object(Object::Dictionary(fd));

    let mut w_arr = Vec::with_capacity(widths.len() * 2);
    for (&gid, &adv) in widths {
        w_arr.push(Object::Integer(i64::from(gid)));
        w_arr.push(Object::Array(vec![Object::Integer(adv)]));
    }
    let mut sys = Dictionary::new();
    sys.set(
        "Registry",
        Object::String(b"Adobe".to_vec(), StringFormat::Literal),
    );
    sys.set(
        "Ordering",
        Object::String(b"Identity".to_vec(), StringFormat::Literal),
    );
    sys.set("Supplement", Object::Integer(0));

    let mut cid = Dictionary::new();
    cid.set("Type", Object::Name(b"Font".to_vec()));
    cid.set("Subtype", Object::Name(b"CIDFontType2".to_vec()));
    cid.set("BaseFont", Object::Name(b"LiberationSans".to_vec()));
    cid.set("CIDSystemInfo", Object::Dictionary(sys));
    cid.set("FontDescriptor", Object::Reference(fd_id));
    cid.set("CIDToGIDMap", Object::Name(b"Identity".to_vec()));
    cid.set("DW", Object::Integer(600));
    cid.set("W", Object::Array(w_arr));
    let cid_id = doc.add_object(Object::Dictionary(cid));

    let mut type0 = Dictionary::new();
    type0.set("Type", Object::Name(b"Font".to_vec()));
    type0.set("Subtype", Object::Name(b"Type0".to_vec()));
    type0.set("BaseFont", Object::Name(b"LiberationSans".to_vec()));
    type0.set("Encoding", Object::Name(b"Identity-H".to_vec()));
    type0.set(
        "DescendantFonts",
        Object::Array(vec![Object::Reference(cid_id)]),
    );
    Ok(doc.add_object(Object::Dictionary(type0)))
}
