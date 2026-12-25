use broxy_gate2d::domain::tag::content_offsets;

#[test]
fn ignore_virtual_metaspace_only_when_next_piece_owns_the_source() -> Result<(), &'static str> {
    let pieces = ["[CLS]", "▁", "code", "▁", "a"].map(String::from);
    let offsets = [(0, 0), (0, 1), (0, 4), (4, 5), (5, 6)];
    assert_eq!(
        content_offsets(&pieces, &offsets)?,
        [(0, 0), (0, 0), (0, 4), (4, 5), (5, 6)]
    );
    Ok(())
}
#[test]
fn preserve_other_order_errors_for_the_decoder() -> Result<(), &'static str> {
    let pieces = ["x", "xx"].map(String::from);
    let bad = [(0, 1), (0, 2)];
    assert_eq!(content_offsets(&pieces, &bad)?, bad);
    assert!(content_offsets(&pieces, &[]).is_err());
    Ok(())
}
