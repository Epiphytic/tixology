# Repository ontology sync

Use `deploy/cloudflare/sync_repository_ontology.py` with a Tix CLI that
supports pinned staged imports and a service that advertises committed RDF
checksums. Select the same origin, project, profile, and ontology family for
each operation. The command binds its local agreement to the selected
signer. The default agreement path is in the checkout's Git directory.
Use `--state` to select another local file.

1. Run `adopt` with a Git commit whose graph matches the current Tix
   publication. This initial comparison reads authenticated RDF parts and
   verifies their hashes. It records the Git revision, file manifest
   checksum, canonical RDF checksum, and committed Tix version and
   transport checksum.
2. Run `check` to compare the local modules and the signed Tix metadata
   against the agreement. The result reports file, graph, version, and
   transport changes independently. A check against an agreed publication
   transfers zero RDF payload bytes.
3. Run `pull` when Tix has changed. Save stdout as a patch and use
   `git apply --check` during review. The command generates the patch from
   the agreed commit, current worktree, and verified remote revision.
   Overlapping edits return a structured conflict and a nonzero status.
   After accepting a matching result in Git, run `adopt` on that commit.
4. Run `push --revision FULL_COMMIT` for a reviewed specification or
   vocabulary change on `origin/main`. The upload uses the verified current
   Tix version as its expected version. The agreement advances only after
   the signed readback agrees with the packed bytes. A retry after a lost
   reply can reconcile the already committed upload using its checksum.

For an immutable history read, use `--family history --source history-SHA`.
The command can verify either a direct snapshot or a manifest and its named
shards. After adoption, it reuses the digest-verified manifest to check
each shard through metadata. Publish new history snapshots through
`deploy/cloudflare/publish_ontology.py --revision FULL_COMMIT`.

An unverified older Tix revision can be attested through the signed
`/imports/rdf-stage/checksum/backfill` endpoint. Use the exact destination,
source, and version. Each request advances at most one part. Retry the
metadata check after the service returns a verified commitment.
