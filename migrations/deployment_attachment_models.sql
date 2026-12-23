CREATE TABLE IF NOT EXISTS deployment_attachment_model_grants (
    conversation TEXT NOT NULL,
    attachment TEXT NOT NULL,
    session TEXT NOT NULL,
    message TEXT NOT NULL,
    digest TEXT NOT NULL,
    revision INTEGER NOT NULL,
    PRIMARY KEY (conversation, attachment, session, message)
) STRICT;
