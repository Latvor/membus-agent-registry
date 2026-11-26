//! Offline derived-view query, filtering, pagination, cache, and subscription-table tests.
use membus_agent_registry::{
    json::{arr, num, obj, parse, st, J},
    testing::{
        build_summary_response, build_view_from_rows, filter_by_tag, paginate_and_frame,
        parse_cursor, parse_limit, parse_query_key, seed_cached_view, subscription_token_epoch,
        M3Op, QueryFilter, QueryKind, SubscriptionOwner, SubscriptionTable, View, ViewCache,
        ViewOp, ERR_CAPACITY, ERR_INCOMPLETE, ERR_MALFORMED, ERR_NOT_REGISTERED, ERR_TOO_LARGE,
        MAX_PAGE_LIMIT, OP_BY_PROCESS, OP_COUNTS, OP_GET, OP_HEALTH, OP_HELLO, OP_LIST,
        OP_REGISTER, OP_REGISTER_LAUNCHER, OP_SUBSCRIBE, OP_UNREGISTER, OP_UNSUBSCRIBE, RECORDS,
        SUBSCRIPTION_LIMIT, VIEW_LIMIT,
    },
    Registry, MAX_FRAME,
};
use std::time::{Duration, Instant};

fn make_registration(
    reg_id: &str,
    pid: u32,
    created: u64,
    state: &str,
    process_state: &str,
    tags_bytes: &str,
) -> J {
    obj(vec![
        ("registration_id", st(reg_id)),
        ("kind", st("host")),
        ("state", st(state)),
        ("process_state", st(process_state)),
        (
            "process",
            obj(vec![("pid", num(pid)), ("creation_filetime", num(created))]),
        ),
        ("tags_bytes", st(tags_bytes)),
        ("tags", parse(tags_bytes).unwrap_or_else(|_| obj(vec![]))),
    ])
}

fn make_projected_row(
    id: &str,
    state: &str,
    process_state: &str,
    pid: u32,
    created: u64,
    registrations: Vec<J>,
) -> J {
    obj(vec![
        ("id", st(id)),
        ("revision", num(1)),
        ("generation", num(1)),
        ("state", st(state)),
        ("process_state", st(process_state)),
        (
            "process",
            obj(vec![("pid", num(pid)), ("creation_filetime", num(created))]),
        ),
        ("registrations", arr(registrations)),
    ])
}

fn make_token(epoch: u64, seq: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&epoch.to_le_bytes());
    out[8..].copy_from_slice(&seq.to_le_bytes());
    out
}

#[test]
fn subscription_token_epoch_extracts_little_endian_prefix() {
    for (epoch, seq) in [
        (0u64, 0u64),
        (1, u64::MAX),
        (0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210),
        (u64::MAX, 42),
    ] {
        let token = make_token(epoch, seq);
        assert_eq!(subscription_token_epoch(&token), epoch);
    }
}

#[test]
fn m3_op_maps_protocol_opcodes_without_magic_numbers() {
    assert_eq!(M3Op::from_opcode(OP_BY_PROCESS), Some(M3Op::ByProcess));
    assert_eq!(M3Op::from_opcode(OP_LIST), Some(M3Op::List));
    assert_eq!(M3Op::from_opcode(OP_COUNTS), Some(M3Op::Summary));
    assert_eq!(M3Op::from_opcode(OP_SUBSCRIBE), Some(M3Op::Subscribe));
    assert_eq!(M3Op::from_opcode(OP_UNSUBSCRIBE), Some(M3Op::Unsubscribe));
    for non_m3 in [
        0u8,
        OP_HELLO,
        OP_REGISTER,
        OP_UNREGISTER,
        OP_REGISTER_LAUNCHER,
        OP_GET,
        OP_HEALTH,
        12,
        255,
    ] {
        assert_eq!(M3Op::from_opcode(non_m3), None, "opcode {non_m3}");
    }
    assert_eq!(ViewOp::ByProcess.opcode(), OP_BY_PROCESS);
    assert_eq!(ViewOp::List.opcode(), OP_LIST);
}

#[test]
fn parse_query_key_strips_transient_fields_only() {
    let a = obj(vec![
        ("op", st("list")),
        ("state", st("up")),
        ("limit", num(10)),
        ("cursor", st("1-1:5")),
        ("deadline_ms", num(250)),
        ("op_id", st("op-1")),
    ]);
    let b = obj(vec![
        ("op", st("list")),
        ("state", st("up")),
        ("limit", num(10)),
        ("deadline_ms", num(5000)),
        ("op_id", st("op-2")),
    ]);
    assert_eq!(parse_query_key(&a), parse_query_key(&b));
    let mut c = b.clone();
    c.put("limit", num(20));
    assert_ne!(parse_query_key(&a), parse_query_key(&c));
}

#[test]
fn parse_cursor_and_limit_validate_syntax_and_bounds() {
    assert_eq!(parse_cursor(&obj(vec![])).unwrap(), None);
    assert_eq!(parse_cursor(&obj(vec![("cursor", J::Null)])).unwrap(), None);
    assert_eq!(parse_cursor(&obj(vec![("cursor", st(""))])).unwrap(), None);
    assert_eq!(
        parse_cursor(&obj(vec![("cursor", st("99-4:17"))])).unwrap(),
        Some(("99-4".to_string(), 17))
    );
    for bad in [
        obj(vec![("cursor", num(5))]),
        obj(vec![("cursor", st("missing-colon"))]),
        obj(vec![("cursor", st("99-4:notanumber"))]),
        obj(vec![("cursor", st("99-4:-1"))]),
    ] {
        assert_eq!(parse_cursor(&bad), Err(ERR_MALFORMED));
    }

    assert_eq!(parse_limit(&obj(vec![])).unwrap(), MAX_PAGE_LIMIT);
    assert_eq!(parse_limit(&obj(vec![("limit", num(1))])).unwrap(), 1);
    assert_eq!(
        parse_limit(&obj(vec![("limit", num(MAX_PAGE_LIMIT))])).unwrap(),
        MAX_PAGE_LIMIT
    );
    for bad in [
        obj(vec![("limit", num(0))]),
        obj(vec![("limit", num(MAX_PAGE_LIMIT + 1))]),
        obj(vec![("limit", st("10"))]),
    ] {
        assert_eq!(parse_limit(&bad), Err(ERR_MALFORMED));
    }
}

#[test]
fn by_process_filter_matches_once_and_refuses_empty_or_malformed() {
    let until = Instant::now() + Duration::from_secs(5);
    let rows = vec![
        make_projected_row(
            "b-dup",
            "up",
            "up",
            100,
            555,
            vec![
                make_registration("one", 100, 555, "up", "up", "{}"),
                make_registration("two", 100, 555, "up", "up", "{}"),
            ],
        ),
        make_projected_row(
            "a-match",
            "up",
            "up",
            100,
            555,
            vec![make_registration("host", 100, 555, "up", "up", "{}")],
        ),
        make_projected_row(
            "c-other",
            "up",
            "up",
            100,
            556,
            vec![make_registration("host", 100, 556, "up", "up", "{}")],
        ),
    ];

    let req = obj(vec![
        ("op", st("by_process")),
        ("pid", num(100)),
        ("creation_filetime", num(555)),
    ]);
    let filter = QueryFilter::parse(&req, QueryKind::ByProcess).unwrap();
    let view = build_view_from_rows(
        rows.clone(),
        QueryKind::ByProcess,
        &filter,
        parse_query_key(&req),
        7,
        until,
    )
    .unwrap();
    let ids: Vec<_> = view.records.iter().map(|r| r.get("id").s()).collect();
    assert_eq!(ids, vec!["a-match", "b-dup"]);
    assert_eq!(view.up, 2);

    let absent_req = obj(vec![
        ("op", st("by_process")),
        ("pid", num(999)),
        ("creation_filetime", num(1)),
    ]);
    let absent_filter = QueryFilter::parse(&absent_req, QueryKind::ByProcess).unwrap();
    assert_eq!(
        build_view_from_rows(
            rows,
            QueryKind::ByProcess,
            &absent_filter,
            parse_query_key(&absent_req),
            7,
            until,
        )
        .err(),
        Some(ERR_NOT_REGISTERED)
    );

    for bad_req in [
        obj(vec![
            ("op", st("by_process")),
            ("pid", num(0)),
            ("creation_filetime", num(1)),
        ]),
        obj(vec![
            ("op", st("by_process")),
            ("pid", num(u32::MAX as u64 + 1)),
            ("creation_filetime", num(1)),
        ]),
        obj(vec![
            ("op", st("by_process")),
            ("pid", num(1)),
            ("creation_filetime", num(0)),
        ]),
        obj(vec![("op", st("by_process")), ("pid", num(1))]),
    ] {
        assert_eq!(
            QueryFilter::parse(&bad_req, QueryKind::ByProcess).err(),
            Some(ERR_MALFORMED)
        );
    }
}

#[test]
fn tag_filter_enforces_exact_bytes_live_contribution_and_corruption_codes() {
    let until = Instant::now() + Duration::from_secs(5);
    let rows = vec![
        // Matching tag on ended contribution + live sibling with different tag:
        // record stays visible ("registered"), but does NOT count as tag-filtered "up".
        make_projected_row(
            "ended-tag-live-sibling",
            "up",
            "up",
            10,
            100,
            vec![
                make_registration("old", 10, 100, "down", "down", r#"{"cohort":[1, 2]}"#),
                make_registration("new", 10, 100, "up", "up", r#"{"cohort":[1,2]}"#),
            ],
        ),
        // Matching tag on live contribution: counts as both registered and up.
        make_projected_row(
            "live-match",
            "up",
            "up",
            11,
            101,
            vec![make_registration(
                "host",
                11,
                101,
                "up",
                "up",
                r#"{"cohort":[1, 2]}"#,
            )],
        ),
        // Unknown physical process state with matching tag: counted in unknown, not up.
        make_projected_row(
            "unknown-match",
            "up",
            "unknown",
            12,
            102,
            vec![make_registration(
                "host",
                12,
                102,
                "up",
                "unknown",
                r#"{"cohort":[1, 2]}"#,
            )],
        ),
    ];

    let req = obj(vec![
        ("op", st("counts")),
        ("tag_key", st("cohort")),
        ("tag_value_bytes", st("[1, 2]")),
    ]);
    let filter = QueryFilter::parse(&req, QueryKind::Summary).unwrap();
    let view = build_view_from_rows(
        rows.clone(),
        QueryKind::Summary,
        &filter,
        parse_query_key(&req),
        42,
        until,
    )
    .unwrap();
    assert_eq!(view.records.len(), 3);
    assert_eq!(view.up, 1);
    assert_eq!(view.unknown, 1);

    let summary = build_summary_response(77, "77-1", &view);
    assert!(summary.get("records").a().is_empty());
    assert!(summary.get("cursor").is_null());
    assert!(!summary.get("more").b());
    assert!(summary.get("complete").b());
    assert!(!summary.get("machine_complete").b());
    assert_eq!(summary.get("registered").n(), Some(3));
    assert_eq!(summary.get("up").n(), Some(1));
    assert_eq!(summary.get("unknown").n(), Some(1));
    assert_eq!(summary.get("epoch").n(), Some(77));
    assert_eq!(summary.get("store_epoch").n(), Some(42));
    assert_eq!(summary.get("snapshot").s(), "77-1");
    assert_eq!(summary.get("coverage").s(), "registered_only");

    // Compact whitespace "[1,2]" is distinct from "[1, 2]".
    let compact_req = obj(vec![
        ("op", st("counts")),
        ("tag_key", st("cohort")),
        ("tag_value_bytes", st("[1,2]")),
    ]);
    let compact_filter = QueryFilter::parse(&compact_req, QueryKind::Summary).unwrap();
    let compact_view = build_view_from_rows(
        rows,
        QueryKind::Summary,
        &compact_filter,
        parse_query_key(&compact_req),
        42,
        until,
    )
    .unwrap();
    assert_eq!(compact_view.records.len(), 1);
    assert_eq!(compact_view.up, 1);

    // Malformed tag requests return ERR_MALFORMED.
    for bad in [
        obj(vec![("op", st("list")), ("tag_key", st("k"))]),
        obj(vec![("op", st("list")), ("tag_value_bytes", st("1"))]),
        obj(vec![
            ("op", st("list")),
            ("tag_key", st("k")),
            ("tag_value_bytes", st("{invalid")),
        ]),
        obj(vec![("op", st("list")), ("state", st("bogus"))]),
    ] {
        assert_eq!(
            QueryFilter::parse(&bad, QueryKind::List).err(),
            Some(ERR_MALFORMED)
        );
    }

    // Corrupted stored tags_bytes returns ERR_INCOMPLETE.
    let corrupt = vec![make_projected_row(
        "corrupt",
        "up",
        "up",
        1,
        1,
        vec![make_registration("host", 1, 1, "up", "up", "not-json")],
    )];
    assert_eq!(
        filter_by_tag(corrupt, "cohort", "1", until).err(),
        Some(ERR_INCOMPLETE)
    );
}

#[test]
fn paginate_and_frame_advances_cursor_and_enforces_frame_limit() {
    let rows: Vec<J> = (0..3)
        .map(|i| {
            make_projected_row(
                &format!("agent-{i}"),
                "up",
                "up",
                10 + i,
                100 + i as u64,
                vec![],
            )
        })
        .collect();
    let bytes = rows.iter().map(|r| r.encode().len()).sum();
    let view = View {
        at: Instant::now(),
        unix_ms: 1234,
        query: r#"{"limit":2,"op":"list"}"#.into(),
        records: rows,
        bytes,
        up: 3,
        unknown: 0,
        store_epoch: 9,
    };

    let page1 = paginate_and_frame(ViewOp::List, 55, "55-1", &view, 0, 2).unwrap();
    assert_eq!(page1.get("records").a().len(), 2);
    assert_eq!(page1.get("cursor").s(), "55-1:2");
    assert!(page1.get("more").b());
    assert_eq!(page1.get("registered").n(), Some(3));

    let page2 = paginate_and_frame(ViewOp::List, 55, "55-1", &view, 2, 2).unwrap();
    assert_eq!(page2.get("records").a().len(), 1);
    assert!(page2.get("cursor").is_null());
    assert!(!page2.get("more").b());

    // Oversized single row must fail with ERR_TOO_LARGE instead of looping or returning empty.
    let huge_row = obj(vec![("id", st("huge")), ("blob", st("x".repeat(MAX_FRAME)))]);
    let huge_view = View {
        at: Instant::now(),
        unix_ms: 1234,
        query: r#"{"op":"list"}"#.into(),
        bytes: huge_row.encode().len(),
        records: vec![huge_row],
        up: 0,
        unknown: 0,
        store_epoch: 9,
    };
    assert_eq!(
        paginate_and_frame(ViewOp::List, 55, "55-2", &huge_view, 0, 10),
        Err(ERR_TOO_LARGE)
    );
}

#[test]
fn view_cache_and_dispatch_resume_cursor_validate_query_and_capacity() {
    let mut cache = ViewCache::default();
    for i in 0..VIEW_LIMIT {
        let v = View {
            at: Instant::now(),
            unix_ms: 1000,
            query: format!(r#"{{"op":"list","n":{i}}}"#),
            records: vec![],
            bytes: 16,
            up: 0,
            unknown: 0,
            store_epoch: 1,
        };
        assert!(cache.insert(10, v).is_ok());
    }
    let overflow = View {
        at: Instant::now(),
        unix_ms: 1000,
        query: r#"{"op":"list"}"#.into(),
        records: vec![],
        bytes: 16,
        up: 0,
        unknown: 0,
        store_epoch: 1,
    };
    assert_eq!(cache.insert(10, overflow), Err(ERR_CAPACITY));

    // Exercise Registry::dispatch cursor resumption cleanly without needing a live store.
    let r = Registry::new(
        r"\\.\pipe\membus-agent-registry-nonexistent-m3-unit".into(),
        "test".into(),
    );
    let list_req = obj(vec![
        ("op", st("list")),
        ("limit", num(1)),
        ("deadline_ms", num(500)),
    ]);
    let query_key = parse_query_key(&list_req);
    let rows = vec![
        make_projected_row("a", "up", "up", 1, 10, vec![]),
        make_projected_row("b", "down", "down", 2, 20, vec![]),
    ];
    let token = seed_cached_view(&r, query_key, rows, 1, 0, 3).unwrap();

    let mut resume = list_req.clone();
    resume.put("cursor", st(format!("{token}:1")));
    let (code, body) = r.dispatch(OP_LIST, resume.encode().as_bytes());
    assert_eq!(code, 0, "{}", body.encode());
    assert_eq!(body.get("records").a().len(), 1);
    assert_eq!(body.get("records").a()[0].get("id").s(), "b");
    assert!(!body.get("more").b());

    // Mismatched query field on cursor returns ERR_MALFORMED.
    let mut mismatched = resume.clone();
    mismatched.put("state", st("up"));
    assert_eq!(
        r.dispatch(OP_LIST, mismatched.encode().as_bytes()).0,
        ERR_MALFORMED
    );

    // Out-of-bounds cursor offset returns ERR_MALFORMED.
    let mut oob = list_req.clone();
    oob.put("cursor", st(format!("{token}:99")));
    assert_eq!(
        r.dispatch(OP_LIST, oob.encode().as_bytes()).0,
        ERR_MALFORMED
    );

    // Unknown / expired snapshot token returns ERR_INCOMPLETE.
    let mut unknown = list_req;
    unknown.put("cursor", st("999-999:0"));
    assert_eq!(
        r.dispatch(OP_LIST, unknown.encode().as_bytes()).0,
        ERR_INCOMPLETE
    );
}

#[test]
fn subscription_table_handoff_cleanup_and_epoch_pruning() {
    let mut table = SubscriptionTable::default();
    let t1 = make_token(10, 1);
    let t2 = make_token(10, 2);
    let t3 = make_token(11, 1);

    table.arm_handoff(t1);
    assert_eq!(table.health(), (1, 0));
    table.complete_handoff(&t1);
    assert_eq!(table.owner_of(&t1), Some(SubscriptionOwner::HandedOff));

    // Refused cancel marks Cleanup; late complete_handoff must NOT revert it to HandedOff.
    table.arm_handoff(t2);
    table.mark_cleanup_if_tracked(&t2);
    table.complete_handoff(&t2);
    assert_eq!(table.owner_of(&t2), Some(SubscriptionOwner::Cleanup));
    assert_eq!(table.health(), (2, 1));

    // Removed token must NOT be resurrected by late complete_handoff or abort_handoff.
    table.remove(&t2);
    table.complete_handoff(&t2);
    table.abort_handoff(&t2);
    assert_eq!(table.owner_of(&t2), None);

    // Epoch pruning retains only matching store_epoch tokens.
    table.insert(t3, SubscriptionOwner::HandedOff);
    table.retain_epoch(11);
    assert_eq!(table.owner_of(&t1), None);
    assert_eq!(table.owner_of(&t3), Some(SubscriptionOwner::HandedOff));

    // Capacity bound at SUBSCRIPTION_LIMIT.
    table.clear();
    for seq in 0..SUBSCRIPTION_LIMIT as u64 {
        table.insert(make_token(11, seq), SubscriptionOwner::HandedOff);
    }
    assert!(table.is_full());
}

#[test]
fn non_quadratic_filtering_at_full_record_capacity() {
    let until = Instant::now() + Duration::from_secs(5);
    let rows: Vec<J> = (0..RECORDS)
        .map(|i| {
            let pid = 1000 + (i % 5) as u32;
            let tag_val = if i % 4 == 0 {
                r#"{"tier":"hot"}"#
            } else {
                r#"{"tier":"cold"}"#
            };
            make_projected_row(
                &format!("agent-{i:04}"),
                "up",
                "up",
                pid,
                5000 + (i % 5) as u64,
                vec![make_registration(
                    "host",
                    pid,
                    5000 + (i % 5) as u64,
                    "up",
                    "up",
                    tag_val,
                )],
            )
        })
        .collect();

    let started = Instant::now();
    let req = obj(vec![
        ("op", st("by_process")),
        ("pid", num(1000)),
        ("creation_filetime", num(5000)),
        ("tag_key", st("tier")),
        ("tag_value_bytes", st("\"hot\"")),
        ("state", st("up")),
    ]);
    let filter = QueryFilter::parse(&req, QueryKind::ByProcess).unwrap();
    let view = build_view_from_rows(
        rows,
        QueryKind::ByProcess,
        &filter,
        parse_query_key(&req),
        1,
        until,
    )
    .unwrap();
    // Indices divisible by both 5 and 4 => multiples of 20 => 2000 / 20 = 100 matches.
    assert_eq!(view.records.len(), 100);
    assert_eq!(view.up, 100);
    assert!(
        view.records
            .windows(2)
            .all(|w| w[0].get("id").s() < w[1].get("id").s()),
        "filtered rows must remain strictly sorted by id"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "linear filtering at full RECORDS capacity took {:?}",
        started.elapsed()
    );
}
