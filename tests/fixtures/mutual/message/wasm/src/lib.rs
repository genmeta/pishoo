const NAME: &str = "std/demo/message";
const PEER: &str = "std/demo/group";
const ROUTES: &str = r#"[
  {"method":"get","path":"/demo/message","handler":"message_and_group"},
  {"method":"get","path":"/demo/message/info","handler":"message_version"}
]"#;

include!("../../../handler.rs");
