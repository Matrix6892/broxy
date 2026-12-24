//! Page-by-page streaming image-only CDR PDF 1.4 builder.

use super::super::raster_clean::encode_clean_jpeg;
use crate::{
    Failure, Result,
    domain::{
        image_buf::RgbImageBuf,
        num::{f32_round_clamped, u32_to_f32},
    },
};
use lopdf::{Dictionary, Document, Object, ObjectId, Stream, xref::XrefType};

/// Page-by-page image-only CDR PDF builder: encodes each redacted page immediately to clean JPEG
/// and drops raw RGB frames without holding the entire document uncompressed in memory.
pub struct StreamingPdfCdrBuilder {
    doc: Document,
    pages_id: ObjectId,
    kid_ids: Vec<Object>,
}

impl Default for StreamingPdfCdrBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingPdfCdrBuilder {
    #[must_use]
    pub fn new() -> Self {
        let mut doc = Document::with_version("1.4");
        doc.reference_table.cross_reference_type = XrefType::CrossReferenceTable;
        let pages_id = doc.new_object_id();
        Self {
            doc,
            pages_id,
            kid_ids: Vec::new(),
        }
    }

    #[must_use]
    pub const fn page_count(&self) -> usize {
        self.kid_ids.len()
    }

    /// Encodes one redacted RGB page as a metadata-free DCTDecode image XObject page.
    pub fn append_page(&mut self, img: &RgbImageBuf) -> Result<()> {
        let jpeg = encode_clean_jpeg(img, 92)?;
        let mut img_dict = Dictionary::new();
        img_dict.set("Type", Object::Name(b"XObject".to_vec()));
        img_dict.set("Subtype", Object::Name(b"Image".to_vec()));
        img_dict.set("Width", Object::Integer(i64::from(img.width)));
        img_dict.set("Height", Object::Integer(i64::from(img.height)));
        img_dict.set("ColorSpace", Object::Name(b"DeviceRGB".to_vec()));
        img_dict.set("BitsPerComponent", Object::Integer(8));
        img_dict.set("Filter", Object::Name(b"DCTDecode".to_vec()));
        let img_id = self
            .doc
            .add_object(Object::Stream(Stream::new(img_dict, jpeg)));

        let (w_pt, h_pt) = page_box_points(img.width, img.height);
        let content_bytes = format!("q {w_pt} 0 0 {h_pt} 0 0 cm /Im0 Do Q").into_bytes();
        let content_id = self.doc.add_object(Object::Stream(Stream::new(
            Dictionary::new(),
            content_bytes,
        )));

        let mut xobj_dict = Dictionary::new();
        xobj_dict.set("Im0", Object::Reference(img_id));
        let mut res_dict = Dictionary::new();
        res_dict.set("XObject", Object::Dictionary(xobj_dict));

        let mut page_dict = Dictionary::new();
        page_dict.set("Type", Object::Name(b"Page".to_vec()));
        page_dict.set("Parent", Object::Reference(self.pages_id));
        page_dict.set(
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), w_pt.into(), h_pt.into()]),
        );
        page_dict.set("Resources", Object::Dictionary(res_dict));
        page_dict.set("Contents", Object::Reference(content_id));
        let page_id = self.doc.add_object(Object::Dictionary(page_dict));
        self.kid_ids.push(Object::Reference(page_id));
        Ok(())
    }

    /// Finalizes `/Pages`, `/Catalog`, and trailer `/Root` with single `startxref` / `%%EOF`.
    pub fn finish(mut self) -> Result<Vec<u8>> {
        if self.kid_ids.is_empty() {
            return Err(Failure::Export);
        }
        let count = i64::try_from(self.kid_ids.len()).map_err(|_| Failure::Export)?;
        let mut pages_dict = Dictionary::new();
        pages_dict.set("Type", Object::Name(b"Pages".to_vec()));
        pages_dict.set("Kids", Object::Array(self.kid_ids));
        pages_dict.set("Count", Object::Integer(count));
        self.doc
            .objects
            .insert(self.pages_id, Object::Dictionary(pages_dict));

        let mut catalog = Dictionary::new();
        catalog.set("Type", Object::Name(b"Catalog".to_vec()));
        catalog.set("Pages", Object::Reference(self.pages_id));
        let catalog_id = self.doc.add_object(Object::Dictionary(catalog));
        self.doc.trailer.set("Root", Object::Reference(catalog_id));

        let mut out = Vec::new();
        self.doc.save_to(&mut out).map_err(|_| Failure::Export)?;
        Ok(out)
    }
}

fn page_box_points(width: u32, height: u32) -> (i64, i64) {
    if width == 0 || height == 0 {
        return (595, 842);
    }
    let w_pt = 595_u32;
    let h_f = u32_to_f32(w_pt) * u32_to_f32(height) / u32_to_f32(width);
    let h_pt = f32_round_clamped(h_f, 2400).max(72);
    (i64::from(w_pt), i64::from(h_pt))
}
