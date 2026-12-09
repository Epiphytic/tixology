const fs = require('node:fs/promises');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { setTimeout } = require('node:timers/promises');
const { performance } = require('node:perf_hooks');

async function hold() {
    const post = process.env.STATE_fixture_gate !== undefined;
    const gate = post ? process.env.STATE_fixture_gate : process.env.INPUT_GATE;
    if (!/^[0-9a-f]{32}$/.test(gate ?? '')) {
        throw new Error('Use a fresh 32-character hexadecimal fixture gate ID');
    }
    const directory = join(tmpdir(), `tix-bel-${gate}`);
    if (!post) {
        await fs.mkdir(directory, { mode: 0o700 });
        await fs.appendFile(process.env.GITHUB_STATE, `fixture_gate=${gate}\n`);
    }
    const phase = post ? 'post' : 'active';
    await fs.writeFile(join(directory, `${phase}.entered`), '', { flag: 'wx' });
    const deadline = performance.now() + 300_000;
    while (performance.now() < deadline) {
        try {
            await fs.access(join(directory, `${phase}.release`));
            await fs.writeFile(join(directory, `${phase}.complete`), '', { flag: 'wx' });
            return;
        } catch (error) {
            if (error.code !== 'ENOENT') {
                throw error;
            }
        }
        await setTimeout(200);
    }
    throw new Error(`No release for the ${phase} gate`);
}

hold().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
});
