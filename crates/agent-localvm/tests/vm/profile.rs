use super::*;

#[test]
#[ignore = "profiles verified image materialization and a signed simulated launch"]
fn profile_32_mib_images() {
    let mut elapsed = Vec::new();
    let size = 32 * 1024 * 1024;
    let bytes = vec![42; size];
    for _ in 0..5 {
        let fixture = Fixture::new();
        fs::write(&fixture.definition.image, &bytes).unwrap();
        let definition = Definition {
            image_sha256: hash(&bytes),
            ..fixture.definition.clone()
        };
        let policy = fixture.policy(&definition);
        let mut ledger = fixture.ledger(&policy);
        let make = |nonce, action| auth(&policy, "job", nonce, action, NOW);
        let start = Instant::now();
        let mut adapter = LocalVm::open(definition, Sim::default()).unwrap();
        adapter.prepare().unwrap();
        ledger
            .reserve(&make("reserve", Action::Reserve(demand("job"))), NOW)
            .unwrap();
        let guest = ledger
            .provision(&make("boot", Action::Create), NOW, &mut adapter)
            .unwrap();
        assert_eq!(guest.phase, Phase::Created);
        elapsed.push(start.elapsed());
    }
    elapsed.sort_unstable();
    eprintln!(
        "{size} bytes each, 5 runs: snapshot and launch median {:?}, range {:?} to {:?}",
        elapsed[2], elapsed[0], elapsed[4]
    );
}
