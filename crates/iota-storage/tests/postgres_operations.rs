//! Environment-gated PostgreSQL operation-audit contract checks.

mod common;

use iota_storage::{OperationStart, PostgresSiteStore, StorageError};

#[test]
fn postgres_operation_audit_preserves_append_and_cursor_contract() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let site = String::from("lab");
    let first = store
        .begin_operation(
            &site,
            &OperationStart {
                actor_id: "operator".into(),
                roles: vec!["admin".into(), "operator".into()],
                action: "flow.read".into(),
                resource: "/flows/cooling".into(),
                recorded_at_ms: 100,
            },
        )
        .expect("begin first operation");
    let second = store
        .begin_operation(
            &site,
            &OperationStart {
                actor_id: "viewer".into(),
                roles: vec!["viewer".into()],
                action: "site.read".into(),
                resource: "/site".into(),
                recorded_at_ms: 101,
            },
        )
        .expect("begin second operation");
    assert!(second > first);
    let other_site = String::from("other");
    let other = store
        .begin_operation(
            &other_site,
            &OperationStart {
                actor_id: "operator".into(),
                roles: vec!["operator".into()],
                action: "site.read".into(),
                resource: "/site".into(),
                recorded_at_ms: 102,
            },
        )
        .expect("begin operation in another site");

    store
        .finish_operation(&site, first, 200, Some("flow-cooling"))
        .expect("finish first operation");
    assert!(store.finish_operation(&site, first, 204, None).is_err());
    assert!(store.finish_operation(&site, other, 200, None).is_err());

    let page = store
        .operations(&site, None, None, 1)
        .expect("read first page");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, second);
    assert_eq!(page.items[0].status_code, None);
    assert_eq!(page.next_before_id, Some(second));

    let page = store
        .operations(&site, None, page.next_before_id, 10)
        .expect("read second page");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, first);
    assert_eq!(page.items[0].start.roles, vec!["admin", "operator"]);
    assert_eq!(page.items[0].status_code, Some(200));
    assert_eq!(page.items[0].target.as_deref(), Some("flow-cooling"));
    assert_eq!(page.next_before_id, None);

    let actor_page = store
        .operations(&site, Some("operator"), None, 100)
        .expect("filter by actor");
    assert_eq!(actor_page.items.len(), 1);
    assert_eq!(actor_page.items[0].id, first);
    assert_eq!(
        store
            .operations(&site, Some("missing"), None, 100)
            .expect("missing actor query")
            .items,
        Vec::new()
    );
    assert!(
        store
            .operations(&site, Some("%\' OR 1=1 --"), None, 100)
            .expect("literal actor query")
            .items
            .is_empty()
    );

    assert!(matches!(
        store.begin_operation(
            &site,
            &OperationStart {
                actor_id: " ".into(),
                roles: Vec::new(),
                action: "site.read".into(),
                resource: "/site".into(),
                recorded_at_ms: 1,
            },
        ),
        Err(StorageError::InvalidOperation)
    ));
    assert!(matches!(
        store.finish_operation(&site, second, 700, None),
        Err(StorageError::InvalidOperation)
    ));
    assert!(matches!(
        store.operations(&site, None, Some(0), 1),
        Err(StorageError::InvalidOperationQuery)
    ));
    assert!(matches!(
        store.operations(&site, None, Some(u64::MAX), 1),
        Err(StorageError::InvalidOperationQuery)
    ));
}
