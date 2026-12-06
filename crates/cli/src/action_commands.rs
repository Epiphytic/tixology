use super::*;

#[derive(Subcommand)]
pub(crate) enum ActionCommand {
    /// Read one page of accepted action evidence in server insertion order
    List {
        task: String,
        #[arg(long)]
        after: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=100))]
        limit: Option<u16>,
        #[arg(long)]
        run_id: Option<String>,
    },
}

impl ActionCommand {
    pub(crate) fn request(self) -> Result<Request> {
        let Self::List {
            task,
            after,
            limit,
            run_id,
        } = self;
        validate_id(&task)?;
        let mut route = format!("/tasks/{task}/actions");
        let mut query = Vec::new();
        if let Some(cursor) = after {
            validate_hex(&cursor, 32)?;
            query.push(format!("after={cursor}"));
        }
        if let Some(run_id) = run_id {
            validate_hex(&run_id, 32)?;
            query.push(format!("run_id={run_id}"));
        }
        if let Some(limit) = limit {
            query.push(format!("limit={limit}"));
        }
        if !query.is_empty() {
            route.push('?');
            route.push_str(&query.join("&"));
        }
        Ok(Request::new(Method::GET, route, None))
    }
}

fn validate_hex(value: &str, length: usize) -> Result<()> {
    if value.len() != length
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid action cursor or run ID".into());
    }
    Ok(())
}
