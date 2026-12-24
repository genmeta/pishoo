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

-- A build binding must resolve to one explicit release of this package.
-- Legacy rows may have missing or repeated archive digests. They contribute
-- NULL keys and cannot be referenced by a build rule or direct IP policy.
ALTER TABLE package_release ADD COLUMN network_build_sha256 TEXT AS
  (CASE WHEN network_version=1 THEN package_sha256 END) VIRTUAL;
CREATE UNIQUE INDEX release_network_build ON package_release(name,network_build_sha256);

-- The shared reader supplies canonical domain names. The extra key keeps
-- declarations attached only to explicit releases, even during replacement.
-- Both stored domain keys exclude empty/malformed labels, the DHttp namespace
-- and numeric final labels (including 0x-prefixed IPv4). The generated GLOB
-- pattern matches a run of 64 non-dot characters, one more than DNS permits.
CREATE UNIQUE INDEX release_network_mode ON package_release(name,version,network_version);
CREATE TABLE package_network_domain (
  package_name TEXT NOT NULL,
  package_version TEXT NOT NULL,
  domain TEXT NOT NULL CHECK(length(domain) BETWEEN 1 AND 253 AND instr(domain,char(0))=0
    AND domain NOT GLOB '*[^a-z0-9.-]*'
    AND domain <> 'dhttp.net' AND domain NOT GLOB '*.dhttp.net'
    AND domain NOT GLOB '[.-]*' AND domain NOT GLOB '*[.-]'
    AND instr(domain,'..')=0 AND instr(domain,'.-')=0 AND instr(domain,'-.')=0
    AND (length(domain)<=63 OR domain NOT GLOB ('*'||replace(printf('%064d',0),'0','[^.]')||'*'))
    AND substr(rtrim('.'||domain,'0123456789'),-1) <> '.'
    AND substr(rtrim('.'||domain,'0123456789abcdef'),-3) <> '.0x'),
  network_version INTEGER AS (1),
  PRIMARY KEY(package_name,package_version,domain),
  FOREIGN KEY(package_name,package_version,network_version)
    REFERENCES package_release(name,version,network_version) ON DELETE CASCADE
) STRICT;

-- Publication is verified for each selected release by the host. A publisher
-- decision must also belong to the registered owner, never an unbound package.
CREATE UNIQUE INDEX package_network_publisher ON package(name,author_subject);
CREATE TABLE package_network_rule (
  package_name TEXT NOT NULL REFERENCES package(name) ON DELETE CASCADE,
  scope TEXT NOT NULL CHECK(scope IN ('publisher','build')),
  binding TEXT NOT NULL CHECK(length(binding)=64 AND instr(binding,char(0))=0
    AND binding NOT GLOB '*[^0-9a-f]*'),
  domain TEXT NOT NULL CHECK(length(domain) BETWEEN 1 AND 253 AND instr(domain,char(0))=0
    AND domain NOT GLOB '*[^a-z0-9.-]*'
    AND domain <> 'dhttp.net' AND domain NOT GLOB '*.dhttp.net'
    AND domain NOT GLOB '[.-]*' AND domain NOT GLOB '*[.-]'
    AND instr(domain,'..')=0 AND instr(domain,'.-')=0 AND instr(domain,'-.')=0
    AND (length(domain)<=63 OR domain NOT GLOB ('*'||replace(printf('%064d',0),'0','[^.]')||'*'))
    AND substr(rtrim('.'||domain,'0123456789'),-1) <> '.'
    AND substr(rtrim('.'||domain,'0123456789abcdef'),-3) <> '.0x'),
  effect TEXT NOT NULL CHECK(effect IN ('allow','deny')),
  publisher_subject TEXT AS (CASE WHEN scope='publisher' THEN binding END),
  build_sha256 TEXT AS (CASE WHEN scope='build' THEN binding END),
  FOREIGN KEY(package_name,publisher_subject)
    REFERENCES package(name,author_subject) ON DELETE CASCADE,
  FOREIGN KEY(package_name,build_sha256)
    REFERENCES package_release(name,network_build_sha256) ON DELETE CASCADE,
  PRIMARY KEY(package_name,scope,binding,domain),
  UNIQUE(package_name,scope,binding,domain,effect)
) STRICT;

-- A domain policy must have a matching allow. An IP is its own exact target
-- and never creates a domain decision. One row represents one allowed range.
CREATE TABLE package_network_policy (
  id INTEGER PRIMARY KEY,
  package_name TEXT NOT NULL REFERENCES package(name) ON DELETE CASCADE,
  scope TEXT NOT NULL CHECK(scope IN ('publisher','build')),
  binding TEXT NOT NULL CHECK(length(binding)=64 AND instr(binding,char(0))=0
    AND binding NOT GLOB '*[^0-9a-f]*'),
  domain TEXT,
  ip TEXT,
  scheme TEXT NOT NULL CHECK(scheme IN ('http','https')),
  port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
  address_range TEXT NOT NULL CHECK(length(address_range)>0 AND instr(address_range,char(0))=0),
  method TEXT CHECK(length(method)>0 AND instr(method,char(0))=0),
  path_prefix TEXT CHECK(path_prefix GLOB '/*' AND instr(path_prefix,char(0))=0),
  http2_only INTEGER NOT NULL DEFAULT 0 CHECK(http2_only IN (0,1)),
  -- NULL uses the host default. Limits constrain the selected target and
  -- never create a second matching policy for that target.
  connect_timeout_ms INTEGER CHECK(connect_timeout_ms>0),
  first_byte_timeout_ms INTEGER CHECK(first_byte_timeout_ms>0),
  read_idle_ms INTEGER CHECK(read_idle_ms>0),
  write_idle_ms INTEGER CHECK(write_idle_ms>0),
  max_request_bytes INTEGER CHECK(max_request_bytes>0),
  max_response_bytes INTEGER CHECK(max_response_bytes>0),
  max_concurrent INTEGER CHECK(max_concurrent>0),
  effect TEXT AS ('allow'),
  ip_build_sha256 TEXT AS (CASE WHEN ip IS NOT NULL THEN binding END),
  CHECK((domain IS NOT NULL AND ip IS NULL) OR
        (domain IS NULL AND ip IS NOT NULL AND scope='build' AND ip=address_range
          AND ip NOT GLOB '*[^0-9a-f.:]*' AND (instr(ip,'.')>0 OR instr(ip,':')>0))),
  FOREIGN KEY(package_name,scope,binding,domain,effect)
    REFERENCES package_network_rule(package_name,scope,binding,domain,effect) ON DELETE CASCADE,
  FOREIGN KEY(package_name,ip_build_sha256)
    REFERENCES package_release(name,network_build_sha256) ON DELETE CASCADE,
  UNIQUE(id,scheme)
) STRICT;
CREATE UNIQUE INDEX network_policy_target ON package_network_policy(
  package_name,scope,binding,ifnull(domain,''),ifnull(ip,''),scheme,port,
  address_range,ifnull(method,''),ifnull(path_prefix,'')
);

-- Only TLS policies can reference host material. A CA reference replaces
-- system roots for this policy. Secret bytes never enter the identity DB.
CREATE TABLE package_network_material (
  policy_id INTEGER NOT NULL,
  purpose TEXT NOT NULL CHECK(purpose IN ('ca','mtls','header')),
  header_name TEXT COLLATE NOCASE,
  material_ref TEXT NOT NULL CHECK(length(material_ref)=64 AND instr(material_ref,char(0))=0
    AND material_ref NOT GLOB '*[^0-9a-f]*'),
  revision INTEGER NOT NULL CHECK(revision>0),
  scheme TEXT AS ('https'),
  CHECK((purpose='header' AND header_name IS NOT NULL AND length(header_name)>0
          AND instr(header_name,char(0))=0) OR (purpose<>'header' AND header_name IS NULL)),
  FOREIGN KEY(policy_id,scheme) REFERENCES package_network_policy(id,scheme) ON DELETE CASCADE
) STRICT;
CREATE UNIQUE INDEX network_material_target ON package_network_material(
  policy_id,purpose,ifnull(header_name,'') COLLATE NOCASE
);

PRAGMA user_version = 6;
