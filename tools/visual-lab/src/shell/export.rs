use crate::{
    Failure, Result,
    domain::{H, Page, W},
};
use std::{
    fs::{DirBuilder, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
};

pub enum Export {
    Off,
    Pgm(PathBuf),
}
impl Export {
    pub fn create() -> Result<Self> {
        let root = PathBuf::from(std::env::var_os("TMPDIR").ok_or(Failure::Export)?);
        if !root.is_absolute() || root.canonicalize().map_err(|_| Failure::Export)? != root {
            return Err(Failure::Export);
        }
        let dir = root.join("visual-lab");
        DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| Failure::Export)?;
        Ok(Self::Pgm(dir))
    }
    pub fn save(&self, stem: &str, page: &Page) -> Result<()> {
        let Self::Pgm(dir) = self else {
            return Ok(());
        };
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(dir.join(format!("{stem}.pgm")))
            .map_err(|_| Failure::Export)?;
        write_pgm(&mut file, page)
    }
}

fn write_pgm(output: &mut impl Write, page: &Page) -> Result<()> {
    write!(output, "P5\n{W} {H}\n255\n").map_err(|_| Failure::Export)?;
    output
        .write_all(page.as_flattened())
        .map_err(|_| Failure::Export)
}

#[cfg(test)]
#[path = "../../tests/export/mod.rs"]
mod tests;
