const actions = new Set(["find", "follow", "explain", "neighborhood"]);
const MAX_HISTORY = 24;

export function queryFor(action, text, predicate, depth, direction = "outgoing") {
    if (!actions.has(action) || !text || text.length > 4096) throw new Error("Invalid selection");
    if (action === "find") return {query:text, page_size:8};
    if (action === "follow") return {iri:text, direction, page_size:8};
    if (action === "neighborhood") {
        if (![0,1,2].includes(depth) || (depth && !predicate)) throw new Error("Invalid traversal");
        return {root:text, predicates:predicate ? [predicate] : [], depth, direction:"both", page_size:4};
    }
    throw new Error("Select a statement to explain");
}

export function ticketFor(iri, project, rows) {
    return rows.find(row => row.path?.startsWith("/task/")
        && iri === "urn:tixology:node:" + project + ":" + row.id);
}

export function describePage(page) {
    const notes = [];
    if (page.complete === false) notes.push("Partial coverage. Some sources are unavailable.");
    if (page.truncated) notes.push("Result limit reached. Narrow your search.");
    if (page.cursor) notes.push("Next page available.");
    if (!(page.items ?? page.entities).length) notes.push("No readable matches.");
    return notes.join(" ") || "End of readable results.";
}

function element(tag, text) {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
}

function button(text, activate) {
    const node = element("button", text);
    node.type = "button";
    node.addEventListener("click", activate);
    return node;
}

function named(term) {
    return term?.startsWith("<") && term.endsWith(">") ? term.slice(1,-1) : null;
}

export function explorer(root, read, project, tickets, denied) {
    const history = [];
    let current;
    let generation = 0;
    const form = document.createElement("form");
    form.autocomplete = "off";
    const label = element("label", "Search ontology by IRI or label");
    const input = document.createElement("input");
    input.id = "ontology-query";
    input.required = true;
    input.maxLength = 4096;
    label.append(input);
    form.append(label, element("button", "Search"));
    const nav = element("div", "");
    const heading = element("h3", "Ontology");
    heading.tabIndex = -1;
    const note = element("p", "Only readable sources are included.");
    note.setAttribute("role","status");
    const list = element("ol","");
    const depth = document.createElement("select");
    depth.id = "ontology-depth";
    for (const n of [1,2]) depth.append(new Option(String(n),String(n)));
    const depthLabel = element("label","Link depth ");
    depthLabel.append(depth);
    root.replaceChildren(form, depthLabel, heading, nav, note, list);

    function follow(iri, dir = "outgoing") {
        return show({action:"follow", body:queryFor("follow",iri,null,null,dir)});
    }

    function links(row, value) {
        if (value.target) row.append(button("Open linked entity", () => follow(value.target)));
        const subject = named(value.subject);
        if (!subject || !value.predicate || value.object.startsWith("_:")) return;
        row.append(button("Evidence", () => show({action:"explain",body:{
            subject, predicate:value.predicate, object:value.object, page_size:8,
        }})));
        row.append(button("Explore this relation", () => show({action:"neighborhood",
            body:queryFor("neighborhood",subject,value.predicate,Number(depth.value))})));
    }

    function render(item) {
        const row = element("li","");
        if (item.iri) row.append(button(item.iri, () => follow(item.iri)));
        if (item.source) row.append(element("small", [item.kind,item.destination,item.source,"v"+item.version]
            .filter(Boolean).join(" · ")));
        if (item.subject) {
            row.append(element("code", [item.subject,item.predicate,item.object].join(" ")));
            links(row,item);
        }
        if (item.statements) {
            row.append(element("small","Depth "+item.depth));
            for (const statement of item.statements) {
                row.append(element("code",statement.predicate+" → "+statement.object.value));
                if (statement.object.type === "iri") {
                    row.append(button("Open "+statement.object.value, () => follow(statement.object.value)));
                }
            }
        }
        return row;
    }

    async function show(request, remember = true) {
        const turn = ++generation;
        if (remember && current) {
            history.push(current);
            if (history.length > MAX_HISTORY) history.shift();
        }
        current = request;
        list.replaceChildren();
        nav.replaceChildren();
        heading.textContent = "Ontology";
        note.textContent = "Checking access…";
        const {action, body} = request;
        try {
            const page = await read(action,body);
            if (turn !== generation || !root.isConnected) return;
            heading.textContent = body.iri || body.root || body.subject || "Search results";
            if (history.length) nav.append(button("Back", () => show(history.pop(),false)));
            if (body.iri) {
                const dir = body.direction === "outgoing" ? "incoming" : "outgoing";
                nav.append(button(dir === "incoming" ? "Incoming links" : "Outgoing links",
                    () => follow(body.iri,dir)));
                const ticket = ticketFor(body.iri,project,tickets);
                if (ticket) nav.append(button("Back to ticket", () => ticket.control.focus()));
            }
            if (page.cursor) nav.append(button("Next page", () => show({
                action, body:{...body,cursor:page.cursor},
            })));
            note.textContent = describePage(page);
            list.replaceChildren(...(page.items ?? page.entities).map(render));
            heading.focus();
        } catch {
            if (turn === generation) denied();
        }
    }

    form.addEventListener("submit", event => {
        event.preventDefault();
        const query = input.value.trim();
        if (query) show({action:"find",body:queryFor("find",query)});
    });
    for (const ticket of tickets) {
        ticket.control = button("Related entities", () => follow("urn:tixology:node:"+project+":"+ticket.id,"incoming"));
        ticket.row.append(ticket.control);
    }
    return () => {
        generation++;
        current = undefined;
        history.length = 0;
        root.replaceChildren();
    };
}
