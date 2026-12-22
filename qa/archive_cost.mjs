// Only imported by the disposable Wrangler configuration in ticket_archive_cost.py.
import entry, { Project as Runtime } from "./build/worker/shim.mjs";

const route = "/__archive_cost";
export default class extends entry {
  fetch(request) {
    if (new URL(request.url).pathname === route) {
      return this.env.PROJECTS.get(this.env.PROJECTS.idFromName("worker-archive")).fetch(request);
    }
    return super.fetch(request);
  }
}

export class Project {
  constructor(state, env) {
    const sql = state.storage.sql;
    const exec = sql.exec.bind(sql);
    this.statements = 0;
    this.pending = [];
    sql.exec = (statement, ...params) => {
      const cursor = exec(statement, ...params);
      this.statements++;
      // Read after the runtime consumes RETURNING rows, never step its cursor.
      const table = statement.match(/(?:into|update|delete from)\s+([\w]+)/i)?.[1];
      if (table || cursor.rowsWritten) this.pending.push([table ?? "other", cursor]);
      return cursor;
    };
    this.runtime = new Runtime(state, env);
  }
  fetch(request) {
    if (new URL(request.url).pathname === route) {
      const writes = {};
      for (const [table, cursor] of this.pending) {
        const count = cursor.rowsWritten;
        if (count) writes[table] = (writes[table] ?? 0) + count;
      }
      const counts = { statements: this.statements, writes };
      this.statements = 0;
      this.pending = [];
      return Response.json(counts);
    }
    return this.runtime.fetch(request);
  }
  alarm(...args) {
    return this.runtime.alarm(...args);
  }
}
