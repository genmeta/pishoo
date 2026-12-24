#[path = "../../common/waz_network.rs"]
mod fixtures;

#[test]
#[ignore = "requires N01 cases, isolated archives and original store downloads"]
fn standalone_archive_reader() {
    fixtures::check_archives(|files, floor| {
        jade_waz::archive::read_manifest_with_network(files, &floor.parse().unwrap())
            .map(|(_, network)| network)
    });
}
