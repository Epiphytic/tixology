import transcript from "./geas-requests.json";

export default {
  async test(_controller, env) {
    for (const vector of transcript.requests) {
      const request = new Request(transcript.origin + vector.target, {
        method: "POST",
        headers: {
          "Authorization": vector.authorization,
          "Content-Type": "application/json",
        },
        body: vector.body,
      });
      const start = performance.now();
      const response = await env.API.fetch(request);
      const body = await response.text();
      console.log("GEAS_RESULT " + JSON.stringify({
        label: vector.label,
        status: response.status,
        mime: response.headers.get("Content-Type"),
        version: response.headers.get("Tixology-Graph-Version"),
        body,
        elapsed_ms: performance.now() - start,
      }));
    }
  },
};
