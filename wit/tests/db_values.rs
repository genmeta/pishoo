use pishoo_sdk::db::{DecodeError, Row, RowExt, Value};

#[test]
fn values_round_trip() {
    assert!(matches!(Value::from(i64::MAX), Value::Integer(i64::MAX)));
    assert_eq!(i64::try_from(Value::from(i64::MAX)).unwrap(), i64::MAX);
    assert_eq!(i32::try_from(Value::from(i32::MIN)).unwrap(), i32::MIN);
    assert!(matches!(Value::from(false), Value::Integer(0)));
    assert!(matches!(Value::from(true), Value::Integer(1)));
    assert!(bool::try_from(Value::from(true)).unwrap());
    assert!(!bool::try_from(Value::from(false)).unwrap());
    assert_eq!(f64::try_from(Value::from(3.75)).unwrap(), 3.75);
    assert_eq!(String::try_from(Value::from("群聊")).unwrap(), "群聊");
    assert_eq!(
        <&str>::try_from(&Value::from("hello".to_owned())).unwrap(),
        "hello"
    );
    assert_eq!(
        Vec::<u8>::try_from(Value::from(vec![0, 255])).unwrap(),
        [0, 255]
    );
}

#[test]
fn rows_support_borrowed_and_optional_columns() {
    let row = Row {
        values: vec![
            Value::from(Some("local")),
            Value::from(None::<bool>),
            Value::from(Some(7_i32)),
            Value::from(vec![1, 2]),
        ],
    };
    assert_eq!(row.get::<&str>(0).unwrap(), "local");
    assert_eq!(row.get::<Option<&str>>(0).unwrap(), Some("local"));
    assert_eq!(row.get::<Option<bool>>(1).unwrap(), None);
    assert_eq!(row.get::<Option<i32>>(2).unwrap(), Some(7));
    assert_eq!(row.get::<Vec<u8>>(3).unwrap(), [1, 2]);
    let Value::Blob(blob) = &row.values[3] else {
        unreachable!()
    };
    assert_eq!(row.get::<&[u8]>(3).unwrap().as_ptr(), blob.as_ptr());
    assert_eq!(
        Option::<String>::try_from(Value::from(Some("ready")))
            .unwrap()
            .as_deref(),
        Some("ready")
    );
    assert_eq!(Option::<Vec<u8>>::try_from(Value::NullVal).unwrap(), None);
}

#[test]
fn invalid_types_ranges_and_indices_return_errors() {
    let row = Row {
        values: vec![Value::from("5"), Value::from(2_i64), Value::from(i64::MAX)],
    };
    assert!(matches!(
        row.get::<Option<i64>>(0),
        Err(DecodeError {
            expected: "i64",
            ..
        })
    ));
    assert!(matches!(
        row.get::<bool>(1),
        Err(DecodeError {
            expected: "bool",
            ..
        })
    ));
    assert!(matches!(
        row.get::<i32>(2),
        Err(DecodeError {
            expected: "i32",
            ..
        })
    ));
    assert!(matches!(
        row.get::<Option<String>>(3),
        Err(DecodeError { column: 3, .. })
    ));
    assert!(matches!(f64::try_from(Value::from(2_i64)), Err("f64")));
    assert!(matches!(String::try_from(Value::NullVal), Err("String")));
}
