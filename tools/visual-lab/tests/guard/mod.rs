use super::{Sealed, verify};
use crate::{
    Failure, Result,
    domain::{
        fixtures::{Family, generate},
        scan,
    },
};
use std::path::Path;

#[test]
fn missing_socket_blocks_even_a_valid_number() -> Result<()> {
    let sample = generate(Family::Invoice, 0)?;
    assert_eq!(
        verify(Path::new("/dev/null/absent.sock"), &sample.text),
        Err(Failure::Gate2)
    );
    Ok(())
}

#[test]
fn local_ui_once_only() -> Result<()> {
    let sample = generate(Family::Invoice, 3)?;
    let reading = scan::read(&sample.page)?;
    for reply in ["OK @O10", "OK @O2", "OK @O1 @O1", "OK @@O1", "OK", "x@O1"] {
        let sealed = Sealed::seal(&sample.page, &reading)?;
        assert!(matches!(sealed.consume(reply), Err(Failure::Reply)));
    }
    let sealed = Sealed::seal(&sample.page, &reading)?;
    assert_eq!(sealed.vault.stats().mlocked_entries, 1);
    let (page, answer) = sealed.consume("OK @O1")?;
    assert!(page == sample.page && *answer == format!("OK {}", sample.text));
    Ok(())
}
