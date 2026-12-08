using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (services = [
  (name = "storage", disk = (path = "geas-storage", writable = true)),
  (name = "geas-qualification", worker = (
    compatibilityDate = "2026-07-17",
    modules = [
      (name = "geas-workerd.mjs", esModule = embed "geas-workerd.mjs"),
      (name = "geas-requests.json", json = embed "geas-requests.json"),
    ],
    bindings = [(name = "API", service = "api")],
  )),
  (name = "api", worker = (
    compatibilityDate = "2026-07-17",
    modules = [
      (name = "index.js", esModule = embed "index.js"),
      (name = "index_bg.wasm", wasm = embed "index_bg.wasm"),
    ],
    bindings = [
      (name = "TIXOLOGY_ORIGIN", text = "https://geas-qualification.invalid"),
      # Public key for disposable secret key 1 in qa/geas_qualification.py.
      (name = "TIXOLOGY_OPERATOR", text = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
      (name = "PROJECTS", durableObjectNamespace = "Project"),
    ],
    durableObjectNamespaces = [(className = "Project", uniqueKey = "tixology-geas-qualification", enableSql = true)],
    durableObjectStorage = (localDisk = "storage"),
  )),
]);
