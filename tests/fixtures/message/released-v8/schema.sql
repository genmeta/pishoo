-- Message database schema v8.
CREATE TABLE chat_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_message_id TEXT NOT NULL CHECK(length(client_message_id) BETWEEN 1 AND 128),
    contact_name TEXT NOT NULL,
    contact_subject TEXT NOT NULL CHECK(length(contact_subject)=64),
    speaker TEXT NOT NULL,
    speaker_subject TEXT NOT NULL CHECK(length(speaker_subject)=64),
    media_type TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    seq INTEGER CHECK(seq > 0),
    member_period INTEGER CHECK(member_period > 0),
    state TEXT NOT NULL CHECK(state IN ('queued','sent','received','failed')),
    next_attempt_at INTEGER,
    error_message TEXT,
    CHECK (instr(contact_name,'~#') > 0 OR member_period IS NULL),
    CHECK ((state='queued') = (next_attempt_at IS NOT NULL))
);

CREATE TABLE chat_changes (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch TEXT,
    contact_name TEXT,
    message_id INTEGER REFERENCES chat_messages(id),
    summary TEXT CHECK (summary IS NULL OR json_valid(summary)),
    CHECK (
        (seq=0 AND epoch IS NOT NULL AND length(epoch)>0
         AND contact_name IS NULL AND message_id IS NULL AND summary IS NULL)
        OR
        (seq>0 AND epoch IS NULL AND contact_name IS NOT NULL
         AND ((message_id IS NULL) <> (summary IS NULL)))
    )
);

INSERT INTO chat_changes(seq,epoch) VALUES(0,lower(hex(randomblob(16))))
ON CONFLICT(seq) DO NOTHING;

CREATE INDEX chat_summary_latest ON chat_changes(contact_name,seq DESC)
WHERE summary IS NOT NULL;

CREATE VIEW conversation_summaries AS
SELECT c.contact_name AS name,
       json_set(c.summary, '$.summary_revision', CAST(c.seq AS TEXT)) AS body
FROM chat_changes AS c
WHERE c.summary IS NOT NULL AND c.seq = (
    SELECT max(s.seq) FROM chat_changes AS s
    WHERE s.contact_name = c.contact_name AND s.summary IS NOT NULL
);

CREATE UNIQUE INDEX message_identity ON chat_messages(
    contact_name, contact_subject, speaker_subject, client_message_id
);
CREATE UNIQUE INDEX conversation_sequence ON chat_messages(contact_name,contact_subject,seq)
WHERE seq IS NOT NULL;
CREATE INDEX message_delivery_due ON chat_messages(next_attempt_at,id) WHERE state='queued';

CREATE INDEX chat_changes_message ON chat_changes(message_id,seq);
CREATE INDEX chat_changes_contact ON chat_changes(contact_name,seq);
CREATE INDEX chat_activity_time ON chat_messages(contact_name,created_at);
CREATE INDEX chat_latest ON chat_messages(contact_name,id);
PRAGMA user_version=8;
