use std::path::Path;

use serde_json::{Value, json};

use crate::{Error, Isolation, Network, Result};

/// Build a Lima 2.3 VZ instance description for an Apple Silicon host.
/// The caller supplies a private, verified image snapshot. Do not use this
/// profile for a job that requires disconnected or mutually isolated guests.
pub fn lima_vz_config(image: &Path, isolation: &Isolation) -> Result<Value> {
    let image = image
        .to_str()
        .filter(|_| image.is_absolute())
        .ok_or(Error::Material)?;
    if isolation.network != Network::TrustedNat
        || !isolation.mounts.is_empty()
        || isolation.image_sha256 == [0; 32]
        || !(128..=1_048_576).contains(&isolation.disk_mib)
        || !(128..=1_048_576).contains(&isolation.memory_mib)
        || !(1..=128).contains(&isolation.vcpus)
    {
        return Err(Error::Definition);
    }

    let digest = isolation
        .image_sha256
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(json!({
        "minimumLimaVersion": "2.3.0",
        "vmType": "vz",
        "arch": "aarch64",
        "images": [{"location": image, "arch": "aarch64", "digest": format!("sha256:{digest}")}],
        "cpus": isolation.vcpus,
        "memory": format!("{}MiB", isolation.memory_mib),
        "disk": format!("{}MiB", isolation.disk_mib),
        "mounts": [],
        "containerd": {"system": false, "user": false},
        "ssh": {"loadDotSSHPubKeys": false, "forwardAgent": false, "overVsock": true},
        "hostResolver": {"enabled": false},
        "networkOpts": {"hostLoopback": false},
        "propagateProxyEnv": false,
        "portForwards": [{"guestPortRange": [1, 65535], "ignore": true}],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MountPin;

    #[test]
    fn lima_requires_explicit_trusted_network() {
        let mut isolation = Isolation {
            image_sha256: [7; 32],
            mounts: vec![],
            network: Network::Disconnected,
            disk_mib: 8192,
            memory_mib: 1024,
            vcpus: 2,
            expires_at_ms: 99,
        };
        let image = Path::new("/private/vm/base.qcow2");
        assert!(lima_vz_config(image, &isolation).is_err());
        isolation.network = Network::TrustedNat;
        let config = lima_vz_config(image, &isolation).unwrap();
        assert_eq!(config["mounts"], serde_json::json!([]));
        assert_eq!(config["networkOpts"]["hostLoopback"], false);
        assert_eq!(config["ssh"]["forwardAgent"], false);
        assert_eq!(config["propagateProxyEnv"], false);
        assert_eq!(config["disk"], "8192MiB");
        assert_eq!(
            config["images"][0]["digest"],
            format!("sha256:{}", "07".repeat(32))
        );
        isolation.mounts.push(MountPin {
            guest_path: "/mnt/tix/secret".to_owned(),
            sha256: [8; 32],
        });
        assert!(lima_vz_config(image, &isolation).is_err());
    }
}
