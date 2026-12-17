INSERT INTO package(name,author,author_subject,is_root,installed_at,default_version)
  SELECT name,author,author_subject,is_root,installed_at,version FROM old_package;
INSERT INTO package_release(name,version,has_lib,has_app,meta_json,
                            package_sha256,signer_fp,installed_at,updated_at)
  SELECT name,version,has_lib,has_app,meta_json,
         package_sha256,signer_fp,installed_at,updated_at FROM old_package;
INSERT INTO package_dependency(package_name,package_version,dependency_name,version,expected_author)
  SELECT d.package_name,p.version,d.dependency_name,d.version,d.expected_author
  FROM old_dependency d LEFT JOIN old_package p ON p.name=d.package_name;
