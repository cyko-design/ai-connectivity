use super::*;
#[test]
fn inactive_adapter_returns_before_any_os_operation() {
    let adapter = MacKeychain;
    assert!(matches!(
        adapter.read(item_key(Account::Alpha)),
        Err(SessionError::StorageUnavailable)
    ));
    assert_eq!(
        adapter
            .replace(
                item_key(Account::Alpha),
                Zeroizing::new(b"synthetic-only".to_vec())
            )
            .err(),
        Some(SessionError::StorageUnavailable)
    );
    assert_eq!(
        adapter.delete(item_key(Account::Alpha)).err(),
        Some(SessionError::StorageUnavailable)
    );
}
