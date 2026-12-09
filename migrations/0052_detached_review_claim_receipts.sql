CREATE INDEX task_detached_release_receipts_by_claim ON task_detached_review_receipts(
    task_id, actor, json_extract(response, '$.claim_id'), json_extract(response, '$.generation')
) WHERE action IN ('submit', 'hold');
