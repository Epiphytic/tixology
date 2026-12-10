-- Schema 51 rows from the dispatcher at 5323ffe37fdda4fa293a230aabc2c7bf11a3586c.
-- The owner claimed historical and held it for the next owner. The next owner
-- resumed it. The owner took a new claim and submitted it for review.

INSERT INTO grants(
    id, parent_id, issuer, recipient, tree, branch, actions, expires_at, delegable, depth,
    revoked_at, deployment_depth
) VALUES
    ('root-task',NULL,'79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','task','/task/',119,NULL,1,1,NULL,NULL),
    ('root-spec',NULL,'79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','spec','/spec/',51,NULL,1,1,NULL,NULL),
    ('root-history',NULL,'79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','history','/history/',9,NULL,1,1,NULL,NULL),
    ('next','root-task','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5','task','/task/historical/',7,NULL,1,2,NULL,NULL);

INSERT INTO nodes(
    id, path, title, version, document, task_open, accepted_at, accepted_by,
    accepted_implicitly, priority
) VALUES
    ('historical','/task/historical/','Historical',1,'null',1,2,'79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',1,100);

INSERT INTO task_work_revisions(
    task_id, revision, author, recorded_at, content, proposal_generation,
    proposal_write_grant_id, proposal_ancestor_grant_id
) VALUES
    ('historical',1,'79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',1,'{"assignee":null,"document":null,"edges":[],"id":"historical","path":"/task/historical/","title":"Historical","tree":"task","version":1}',NULL,NULL,NULL);

INSERT INTO task_work_state(
    task_id, effective_revision, pending_revision
) VALUES
    ('historical',1,NULL);

INSERT INTO task_claim_acquisitions(
    generation, task_id, owner, previous_owner, previous_assignee, assignee, claim_grant_id,
    claim_lineage, acquired_at, acquired_revision, forced
) VALUES
    ('3044ab9c27b93e45d9727095a382d1b797a8f54582352f6e93a07099f973ab75','historical','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',NULL,NULL,NULL,'root-task','[{"id":"root-task","issuer":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","parent_id":null,"recipient":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}]',4,1,0),
    ('8048777bd69fa1a312dc7cce94005267fb26d49e9e380061483d406a61e1a837','historical','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',NULL,NULL,NULL,'root-task','[{"id":"root-task","issuer":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","parent_id":null,"recipient":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}]',7,1,0);

INSERT INTO task_detached_review(
    task_id, path, operation_id, owner, claim_id, generation, revision, artifact_head,
    evidence, state, next_owner, reviewer, review_generation, review_expires_at, merge_commit
) VALUES
    ('historical','/task/historical/','later-submit','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','f4177c8a343f7b1acb646888868cbab97bbf37d89dc054429ab1eedb9ef21083','8048777bd69fa1a312dc7cce94005267fb26d49e9e380061483d406a61e1a837',1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','Verified changes','awaiting_review',NULL,NULL,NULL,NULL,NULL);

INSERT INTO task_detached_review_receipts(
    task_id, operation_id, actor, action, request_sha256, response
) VALUES
    ('historical','prior-hold','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','hold','24d1bbda209f561ef755d65fe7e9ba6d6c68f0c32d3865d8b31a0e33e14ca923','{"artifact_head":null,"claim_id":"31341e659ac73f431e42cf43f40c655fd49987aababffce87aa0489a5144e505","evidence":"Verified checkpoint","generation":"3044ab9c27b93e45d9727095a382d1b797a8f54582352f6e93a07099f973ab75","handoff_operation_id":"prior-hold","merge_commit":null,"next_owner":"c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5","operation_id":"prior-hold","owner":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","released":true,"review_expires_at":null,"review_generation":null,"reviewer":null,"revision":1,"state":"held","task_id":"historical"}'),
    ('historical','resumed','c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5','resume','e5084a184631d7a32183c8e10cd26dcb651ffa0e3a94bcf9d8699ea7f9c75068','{"artifact_head":null,"claim_id":"31341e659ac73f431e42cf43f40c655fd49987aababffce87aa0489a5144e505","coordinator_recovery":false,"evidence":"Verified checkpoint","generation":"3044ab9c27b93e45d9727095a382d1b797a8f54582352f6e93a07099f973ab75","handoff_operation_id":"prior-hold","merge_commit":null,"next_owner":"c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5","owner":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","resume_actor":"c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5","resume_evidence":"Resume","review_expires_at":null,"review_generation":null,"reviewer":null,"revision":1,"state":"requeued","task_id":"historical"}'),
    ('historical','later-submit','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','submit','76b639a995e80d15180611a099e2a8ab6d38fd5d2df1d60309cfa97ec4cce0d5','{"artifact_head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","claim_id":"f4177c8a343f7b1acb646888868cbab97bbf37d89dc054429ab1eedb9ef21083","evidence":"Verified changes","generation":"8048777bd69fa1a312dc7cce94005267fb26d49e9e380061483d406a61e1a837","handoff_operation_id":"later-submit","merge_commit":null,"next_owner":null,"operation_id":"later-submit","owner":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","released":true,"review_expires_at":null,"review_generation":null,"reviewer":null,"revision":1,"state":"awaiting_review","task_id":"historical"}');
