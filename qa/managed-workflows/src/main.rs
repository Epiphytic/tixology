use std::io::{self, Read};

use managed_workflows_replay::{Result, checkpoint, resume, signed_service};
use tixology_workflow::managed_workflows::demonstration_vectors;

fn main() -> Result<()> {
    let action = std::env::args().nth(1).ok_or("missing fixture action")?;
    let output = match action.as_str() {
        "vectors" => serde_json::to_string(&demonstration_vectors()?)?,
        "signed-vectors" => signed_service::corpus()?,
        "checkpoint" | "resume" | "signed-checkpoint" | "signed-resume" => {
            let mut input = Vec::new();
            io::stdin().read_to_end(&mut input)?;
            match action.as_str() {
                "checkpoint" => checkpoint(&input)?,
                "resume" => resume(&input)?,
                "signed-checkpoint" => signed_service::checkpoint(&input)?,
                _ => signed_service::resume(&input)?,
            }
        }
        _ => return Err("unknown fixture action".into()),
    };
    println!("{output}");
    Ok(())
}
