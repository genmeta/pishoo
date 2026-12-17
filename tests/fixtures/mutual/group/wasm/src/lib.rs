const NAME: &str = "std/demo/group";
const PEER: &str = "std/demo/message";
const ROUTES: &str = r#"[
  {"method":"get","path":"/demo/group","handler":"group_and_message"},
  {"method":"get","path":"/demo/group/info","handler":"group_version"}
]"#;

include!("../../../handler.rs");
