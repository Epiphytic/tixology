const ID = /^[a-zA-Z0-9_-]{1,128}$/;
const PUBLIC_KEY = /^[a-f0-9]{64}$/;
const INVITATION_ID = /^[a-f0-9]{32}$/;
const SCOPE = /^\/(task|spec)\/(?:[a-z0-9_-]+\/)*$/;
const MAX_ROWS = 25;

function requireState(valid) {
    if (!valid) throw new Error("dashboard authorization unavailable");
}

export function invitationFields(fields) {
    const project = fields.project;
    const invitation_id = fields.invitation_id;
    const secret = fields.secret;
    requireState(typeof project === "string" && ID.test(project) && INVITATION_ID.test(invitation_id) && PUBLIC_KEY.test(secret));
    return { project, invitation_id, secret };
}

export function parseInvitation(fragment, origin) {
    const params = new URLSearchParams(fragment.slice(1));
    const keys = ["origin", "project", "invitation_id", "secret"];
    requireState([...params].length === keys.length && keys.every(key => params.getAll(key).length === 1));
    requireState(params.get("origin") === origin);
    return invitationFields(Object.fromEntries(params));
}

function validScope(scope) {
    return typeof scope === "string" && scope.length <= 1024 && SCOPE.test(scope);
}

function matched(response, target, publicKey) {
    const data = response?.data;
    requireState(response?.status === 200 && data?.version === 1 && data.project === target.project
        && data.scope === target.scope && data.browser_key === publicKey
        && Number.isSafeInteger(data.valid_for) && data.valid_for > 0 && data.valid_for <= 15);
    return data;
}

export class DashboardSession {
    #epoch = 0;
    #pending;
    #active;
    #request;
    #now;

    constructor(request, now = () => performance.now()) {
        this.#request = request;
        this.#now = now;
    }

    clear() {
        this.#epoch += 1;
        this.#pending = undefined;
        this.#active = undefined;
    }

    async #call(message, epoch) {
        const value = await this.#request(message);
        requireState(this.#epoch === epoch);
        return value;
    }

    async reviewInvitation(invitation) {
        this.clear();
        const epoch = this.#epoch;
        const link = invitationFields(invitation);
        const opened = await this.#call({ action: "enroll" }, epoch);
        const publicKey = opened.publicKey;
        requireState(opened.state === "ready" && PUBLIC_KEY.test(publicKey));

        const start = this.#now();
        const { status, data } = await this.#call({
            action: "operation", project: link.project, expectedKey: publicKey,
            operation: { op: "preview", invitation_id: link.invitation_id, secret: link.secret },
        }, epoch);
        requireState(status === 200 && data?.version === 1 && data.project === link.project
            && data.invitation_id === link.invitation_id && data.browser_key === publicKey
            && validScope(data.scope) && Number.isSafeInteger(data.valid_for)
            && data.valid_for > 0 && data.valid_for <= 600);
        const target = { project: link.project, scope: data.scope };
        this.#pending = { link, target, publicKey, deadline: start + (data.valid_for - 1) * 1000 };
        return { ...target, publicKey, deadline: this.#pending.deadline };
    }

    async pairInvitation() {
        const pending = this.#pending;
        requireState(pending && this.#now() < pending.deadline);
        const epoch = this.#epoch;
        const { link, target, publicKey } = pending;
        const { status, data } = await this.#call({
            action: "operation", project: target.project, expectedKey: publicKey,
            operation: { op: "pair", invitation_id: link.invitation_id, secret: link.secret },
        }, epoch);
        requireState(status === 200 && data?.version === 1 && data.browser_key === publicKey
            && data.invitation_id === link.invitation_id);
        this.#pending = undefined;
        return target;
    }

    async #authorize(target, publicKey, epoch) {
        const started = this.#now();
        const response = await this.#call({
            action: "operation", project: target.project, expectedKey: publicKey,
            operation: { op: "access", scope: target.scope },
        }, epoch);
        const data = matched(response, target, publicKey);
        const deadline = started + (data.valid_for - 1) * 1000;
        requireState(this.#now() < deadline);
        return deadline;
    }

    async openTarget(target) {
        this.clear();
        const epoch = this.#epoch;
        requireState(validTarget(target));
        const opened = await this.#call({ action: "open" }, epoch);
        const publicKey = opened.publicKey;
        requireState(opened.state === "ready" && PUBLIC_KEY.test(publicKey));
        const authorizedUntil = await this.#authorize(target, publicKey, epoch);
        const started = this.#now();
        const result = await this.#call({
            action: "operation", project: target.project, expectedKey: publicKey,
            operation: { op: "read", scope: target.scope, limit: MAX_ROWS },
        }, epoch);
        const data = matched(result, target, publicKey);
        requireState(Array.isArray(data.items) && data.items.length <= MAX_ROWS
            && data.items.every(item => typeof item?.id === "string" && ID.test(item.id) && validScope(item.path)
                && item.path.startsWith(target.scope) && typeof item.title === "string")
            && typeof data.has_more === "boolean");
        // Denial after an in-flight read discards its bytes before rendering.
        const checkedUntil = await this.#authorize(target, publicKey, epoch);
        const deadline = Math.min(authorizedUntil, checkedUntil, started + (data.valid_for - 1) * 1000);
        requireState(this.#now() < deadline);
        this.#active = { target, publicKey, deadline };
        return { items: data.items, hasMore: data.has_more, deadline };
    }

    async rdf(action, body) {
        const active = this.#active;
        const epoch = this.#epoch;
        requireState(active && this.#now() < active.deadline);
        const {target,publicKey} = active;
        const until = await this.#authorize(target,publicKey,epoch);
        const result = await this.#call({
            action:"operation", project:target.project, expectedKey:publicKey,
            operation:{op:"rdf", action, body},
        },epoch);
        await this.#authorize(target,publicKey,epoch);
        requireState(this.#now() < Math.min(until, active.deadline));
        if ([404,409,413].includes(result.status)) {
            return {items:[], complete:false, truncated:result.status === 413};
        }
        requireState(result.status === 200 &&
            Array.isArray(action === "neighborhood" ? result.data?.entities : result.data?.items));
        return result.data;
    }

    async status(limit = 50) {
        const active = this.#active;
        const epoch = this.#epoch;
        requireState(active && this.#now() < active.deadline);
        const { target, publicKey } = active;
        const until = await this.#authorize(target, publicKey, epoch);
        const started = this.#now();
        const result = await this.#call({
            action: "operation", project: target.project, expectedKey: publicKey,
            operation: { op: "status", scope: target.scope, limit },
        }, epoch);
        if (result.status === 404) {
            await this.#authorize(target, publicKey, epoch);
            requireState(this.#now() < Math.min(until, active.deadline));
            return null;
        }
        const data = matched(result, target, publicKey);
        requireState(Array.isArray(data.items));
        await this.#authorize(target, publicKey, epoch);
        requireState(this.#now() < Math.min(until, active.deadline, started + (data.valid_for - 1) * 1000));
        return data;
    }

    async taskDetail(id) {
        const active = this.#active;
        const epoch = this.#epoch;
        requireState(active && this.#now() < active.deadline && typeof id === "string" && ID.test(id));
        const { target, publicKey } = active;
        const until = await this.#authorize(target, publicKey, epoch);
        const started = this.#now();
        const result = await this.#call({
            action: "operation", project: target.project, expectedKey: publicKey,
            operation: { op: "task_detail", scope: target.scope, id },
        }, epoch);
        if (result.status === 404) {
            await this.#authorize(target, publicKey, epoch);
            requireState(this.#now() < Math.min(until, active.deadline));
            return null;
        }
        const data = matched(result, target, publicKey);
        requireState(data.task?.id === id);
        await this.#authorize(target, publicKey, epoch);
        requireState(this.#now() < Math.min(until, active.deadline, started + (data.valid_for - 1) * 1000));
        return data;
    }

    async phaseDetail(phase, limit = 50) {
        const active = this.#active;
        const epoch = this.#epoch;
        requireState(active && this.#now() < active.deadline && typeof phase === "string" && ID.test(phase));
        const { target, publicKey } = active;
        const until = await this.#authorize(target, publicKey, epoch);
        const started = this.#now();
        const result = await this.#call({
            action: "operation", project: target.project, expectedKey: publicKey,
            operation: { op: "phase_detail", scope: target.scope, phase, limit },
        }, epoch);
        if (result.status === 404) {
            await this.#authorize(target, publicKey, epoch);
            requireState(this.#now() < Math.min(until, active.deadline));
            return null;
        }
        const data = matched(result, target, publicKey);
        requireState(data.phase?.id === phase);
        await this.#authorize(target, publicKey, epoch);
        requireState(this.#now() < Math.min(until, active.deadline, started + (data.valid_for - 1) * 1000));
        return data;
    }

    async refresh() {
        const active = this.#active;
        requireState(active && this.#now() < active.deadline);
        const renewed = await this.#authorize(active.target, active.publicKey, this.#epoch);
        active.deadline = renewed;
        return renewed;
    }
}

export function validTarget(value) {
    return typeof value?.project === "string" && ID.test(value.project) && validScope(value.scope);
}
