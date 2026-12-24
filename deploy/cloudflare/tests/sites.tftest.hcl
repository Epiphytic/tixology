mock_provider "cloudflare" {}

variables {
  account_id       = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  zone_id          = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  hostname         = "dev.example.com"
  worker_name      = "tixology-dev"
  cold_root        = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
  bundle_directory = "tests/fixtures"
}

run "dev_site" {
  command = plan

  assert {
    condition     = output.cold_root == var.cold_root
    error_message = "Terraform state must retain the public cold root for setup retry checks."
  }

  assert {
    condition     = terraform_data.worker_identity.triggers_replace == { account_id = var.account_id, worker_name = var.worker_name }
    error_message = "The protected Worker identity must track both the account and Worker name."
  }

  assert {
    condition     = cloudflare_worker.site.name == "tixology-dev" && cloudflare_worker.site.account_id == var.account_id
    error_message = "Dev must have its own Worker in the configured account."
  }

  assert {
    condition     = cloudflare_workers_custom_domain.site.hostname == "dev.example.com" && cloudflare_workers_custom_domain.site.zone_id == var.zone_id && cloudflare_workers_custom_domain.site.service == "tixology-dev"
    error_message = "The custom domain must route to the selected Worker and zone."
  }

  assert {
    condition     = !cloudflare_worker.site.subdomain.enabled && !cloudflare_worker.site.subdomain.previews_enabled && !cloudflare_workers_custom_domain.site.previews_enabled && cloudflare_workers_custom_domain.site.enabled
    error_message = "Only the custom domain should be enabled."
  }

  assert {
    condition     = cloudflare_worker_version.site.main_module == "onboarding.js" && cloudflare_worker_version.site.deploy && toset([for m in cloudflare_worker_version.site.modules : "${m.name}:${m.content_type}"]) == toset(["onboarding.js:application/javascript+module", "index.js:application/javascript+module", "index_bg.wasm:application/wasm"])
    error_message = "The deployment must activate a version containing the JavaScript entrypoint and its Wasm module."
  }

  assert {
    condition     = cloudflare_worker_version.site.exports.Project.type == "durable-object" && cloudflare_worker_version.site.exports.Project.storage == "sqlite"
    error_message = "The Project class must provision a SQLite Durable Object namespace."
  }

  assert {
    condition = anytrue([
      for b in cloudflare_worker_version.site.bindings :
      b.name == "PROJECTS" && b.type == "durable_object_namespace" && b.class_name == "Project"
    ])
    error_message = "PROJECTS must bind the local Project Durable Object class."
  }

  assert {
    condition = alltrue([
      for name, value in { TIXOLOGY_ORIGIN = "https://dev.example.com", TIXOLOGY_COLD_ROOT = var.cold_root } :
      anytrue([for b in cloudflare_worker_version.site.bindings : b.name == name && b.type == "plain_text" && b.text == value])
    ])
    error_message = "Authentication needs the selected canonical HTTPS origin and public cold root key."
  }
}

run "prod_site" {
  command = plan
  variables {
    zone_id     = "cccccccccccccccccccccccccccccccc"
    hostname    = "prod.example.net"
    worker_name = "tixology-prod"
  }

  assert {
    condition     = cloudflare_worker.site.name == "tixology-prod" && cloudflare_workers_custom_domain.site.service == "tixology-prod" && cloudflare_workers_custom_domain.site.hostname == "prod.example.net" && cloudflare_workers_custom_domain.site.zone_id == "cccccccccccccccccccccccccccccccc"
    error_message = "Prod must use its own Worker, custom domain, and selected zone."
  }

  assert {
    condition     = anytrue([for b in cloudflare_worker_version.site.bindings : b.name == "TIXOLOGY_ORIGIN" && b.text == "https://prod.example.net"])
    error_message = "Prod must verify signatures for its own HTTPS origin."
  }
}

run "invalid_canonical_hostname" {
  command = plan
  variables {
    hostname = "https://dev.example.com/"
  }
  expect_failures = [var.hostname]
}

run "invalid_public_key" {
  command = plan
  variables {
    cold_root = "not-a-public-key"
  }
  expect_failures = [var.cold_root]
}

run "jwt_configuration" {
  command = plan
  variables {
    jwt_config = "{\"issuers\":[]}"
  }

  assert {
    condition     = anytrue([for b in cloudflare_worker_version.site.bindings : b.name == "TIXOLOGY_JWT_CONFIG" && b.type == "plain_text" && b.text == var.jwt_config])
    error_message = "JWT settings must reach the selected site's Worker."
  }
}

run "federated_authentication" {
  command = plan
  variables {
    federated_auth_config = "{\"profiles\":{}}"
  }

  assert {
    condition     = anytrue([for b in cloudflare_worker_version.site.bindings : b.name == "TIXOLOGY_FEDERATED_AUTH_CONFIG" && b.type == "plain_text" && b.text == var.federated_auth_config])
    error_message = "Federated trust profiles must reach the selected site's Worker."
  }
}
