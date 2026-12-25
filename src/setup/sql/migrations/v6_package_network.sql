-- Keep the deferred default-version FK and all existing dependency edges.
-- Old releases, including those with no archive digest, retain mode zero.
ALTER TABLE package_release ADD COLUMN component_sha256 TEXT;
ALTER TABLE package_release ADD COLUMN network_version INTEGER NOT NULL DEFAULT 0
  CHECK(network_version IN (0,1))
  CHECK(network_version=0 OR (
    has_lib=1 AND
    typeof(package_sha256)='text' AND length(package_sha256)=64 AND
    instr(package_sha256,char(0))=0 AND package_sha256 NOT GLOB '*[^0-9a-f]*' AND
    typeof(component_sha256)='text' AND length(component_sha256)=64 AND
    instr(component_sha256,char(0))=0 AND component_sha256 NOT GLOB '*[^0-9a-f]*'
  ));

-- The shared reader supplies canonical DNS names and origins. The extra key keeps
-- declarations attached only to explicit releases, even during replacement.
-- Domain keys exclude empty/malformed labels, the DHttp namespace
-- and numeric final labels (including 0x-prefixed IPv4). The generated GLOB
-- pattern matches a run of 64 non-dot characters, one more than DNS permits.
CREATE UNIQUE INDEX release_network_mode ON package_release(name,version,network_version);
CREATE TABLE package_network_domain (
  package_name TEXT NOT NULL,
  package_version TEXT NOT NULL,
  domain TEXT NOT NULL CHECK(instr(domain,char(0))=0 AND (
    (length(domain) BETWEEN 1 AND 253
    AND domain NOT GLOB '*[^a-z0-9.-]*'
    AND domain <> 'dhttp.net' AND domain NOT GLOB '*.dhttp.net'
    AND domain NOT GLOB '[.-]*' AND domain NOT GLOB '*[.-]'
    AND instr(domain,'..')=0 AND instr(domain,'.-')=0 AND instr(domain,'-.')=0
    AND (length(domain)<=63 OR domain NOT GLOB ('*'||replace(printf('%064d',0),'0','[^.]')||'*'))
    AND substr(rtrim('.'||domain,'0123456789'),-1) <> '.'
    AND substr(rtrim('.'||domain,'0123456789abcdef'),-3) <> '.0x')
    OR (length(domain) BETWEEN 8 AND 267
        AND (domain GLOB 'http://?*' OR domain GLOB 'https://?*')
        AND instr(substr(domain,instr(domain,'://')+3),'/')=0
        AND replace(replace(domain,'[',''),']','') NOT GLOB '*[^a-z0-9.:/-]*'
        AND instr(domain,'@')=0 AND instr(domain,'?')=0 AND instr(domain,'#')=0)
  )),
  network_version INTEGER AS (1),
  PRIMARY KEY(package_name,package_version,domain),
  FOREIGN KEY(package_name,package_version,network_version)
    REFERENCES package_release(name,version,network_version) ON DELETE CASCADE
) STRICT;

PRAGMA user_version = 6;
