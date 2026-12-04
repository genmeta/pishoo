use super::*;

#[test]
fn lists_contacts_through_a_profile_parent_alias_without_following_database_paths() {
    let root = tempfile::tempdir().unwrap();
    let actual = root.path().join("actual");
    let alias = root.path().join("alias");
    let directory = actual.join("alice/.volume/sys/access");
    std::fs::create_dir_all(&directory).unwrap();
    std::os::unix::fs::symlink(&actual, &alias).unwrap();
    let database = directory.join("database");
    Connection::open(&database)
        .unwrap()
        .execute_batch(
            "CREATE TABLE contacts (name, subject_id, alias, class, description, status,
                created_at, updated_at, requests, offers);
             INSERT INTO contacts VALUES ('bob.dhttp.net', NULL, NULL, '', '', 0, 1, 2, '{}', '{}');",
        )
        .unwrap();

    let profile = IdentityProfile::try_from(alias.join("alice")).unwrap();
    let page = read(&profile, "/std/contact/list", "name").unwrap();
    assert_eq!(page["total"], 1);
    assert_eq!(page["items"][0]["name"], "bob.dhttp.net");

    let linked = directory.join("other-database");
    std::fs::rename(&database, &linked).unwrap();
    std::os::unix::fs::symlink(&linked, &database).unwrap();
    assert!(read(&profile, "/std/contact/list", "name").is_err());
    std::fs::remove_file(&database).unwrap();
    std::fs::rename(&linked, &database).unwrap();

    let linked_directory = directory.with_file_name("other-access");
    std::fs::rename(&directory, &linked_directory).unwrap();
    std::os::unix::fs::symlink(&linked_directory, &directory).unwrap();
    assert!(read(&profile, "/std/contact/list", "name").is_err());
}
