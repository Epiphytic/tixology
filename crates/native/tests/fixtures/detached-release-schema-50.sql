-- Schema 50 rows from the dispatcher at de2a037ad20932e39d43482d401ec027ca1e552c.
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
    ('1b33502d57219da28f0273e7958ba775dacaf715cd0752f5eda443f61e87e74d','historical','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',NULL,NULL,NULL,'root-task','[{"id":"root-task","issuer":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","parent_id":null,"recipient":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}]',4,1,0),
    ('2f82d6c77d2a7221a3e344aa6aa8221a6d6f42d29b56619cb40ebfafbdecd385','historical','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',NULL,NULL,NULL,'root-task','[{"id":"root-task","issuer":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","parent_id":null,"recipient":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}]',7,1,0);

INSERT INTO task_detached_review(
    task_id, path, operation_id, owner, claim_id, generation, revision, artifact_head,
    evidence, state, next_owner, reviewer, review_generation, review_expires_at, merge_commit
) VALUES
    ('historical','/task/historical/','later-submit','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','35d6c37394c0f70bfb9f23ec576628ddfd768c0ee587b586f0a15da6d3f1e436','2f82d6c77d2a7221a3e344aa6aa8221a6d6f42d29b56619cb40ebfafbdecd385',1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','Verified changes','awaiting_review',NULL,NULL,NULL,NULL,NULL);

INSERT INTO task_detached_review_receipts(
    task_id, operation_id, actor, action, request_sha256, response
) VALUES
    ('historical','prior-hold','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','hold','7ecd00bd56788869db329e028876d824bc6ee3bbfec244d79abc94ff39dba2a9','{"artifact_head":null,"claim_id":"5946be8429b34696c29739766ac5885806099d60312836779a4c5e729eda9e04","evidence":"Verified checkpoint","generation":"1b33502d57219da28f0273e7958ba775dacaf715cd0752f5eda443f61e87e74d","handoff_operation_id":"prior-hold","merge_commit":null,"next_owner":"c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5","operation_id":"prior-hold","owner":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","released":true,"review_expires_at":null,"review_generation":null,"reviewer":null,"revision":1,"state":"held","task_id":"historical"}'),
    ('historical','resumed','c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5','resume','e5084a184631d7a32183c8e10cd26dcb651ffa0e3a94bcf9d8699ea7f9c75068','{"artifact_head":null,"claim_id":"5946be8429b34696c29739766ac5885806099d60312836779a4c5e729eda9e04","coordinator_recovery":false,"evidence":"Verified checkpoint","generation":"1b33502d57219da28f0273e7958ba775dacaf715cd0752f5eda443f61e87e74d","handoff_operation_id":"prior-hold","merge_commit":null,"next_owner":"c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5","owner":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","resume_actor":"c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5","resume_evidence":"Resume","review_expires_at":null,"review_generation":null,"reviewer":null,"revision":1,"state":"requeued","task_id":"historical"}'),
    ('historical','later-submit','79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798','submit','7665d6008d9f3e24e0eb9628bbc24b2089a70f9cf80e6f679b1f685ac9526f97','{"artifact_head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","claim_id":"35d6c37394c0f70bfb9f23ec576628ddfd768c0ee587b586f0a15da6d3f1e436","evidence":"Verified changes","generation":"2f82d6c77d2a7221a3e344aa6aa8221a6d6f42d29b56619cb40ebfafbdecd385","handoff_operation_id":"later-submit","merge_commit":null,"next_owner":null,"operation_id":"later-submit","owner":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","released":true,"review_expires_at":null,"review_generation":null,"reviewer":null,"revision":1,"state":"awaiting_review","task_id":"historical"}');
