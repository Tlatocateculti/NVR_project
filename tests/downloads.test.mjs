import test from 'node:test';
import assert from 'node:assert/strict';
import {
    normalizeSettings,
    suggestedFilename,
    createUniqueFile,
    streamToFile,
    formatSpeedBps,
    formatJobTelemetry,
} from '../static/downloads.mjs';

test('stored settings reject unknown formats and preserve explicit choices', () => {
    assert.deepEqual(normalizeSettings({ format: 'exe', quality: 'invalid', askEveryTime: 'yes' }),
        { format: 'avi', quality: 'original', fps: 'original', askEveryTime: false, anonymize: false, alarmOnly: false });
    assert.deepEqual(normalizeSettings({ format: 'mp4', quality: '720p', fps: '15', askEveryTime: true, anonymize: true, alarmOnly: true }),
        { format: 'mp4', quality: '720p', fps: '15', askEveryTime: true, anonymize: true, alarmOnly: true });
});

test('suggested filename is portable between Windows and Unix clients', () => {
    const name = suggestedFilename({ dvr_id: '3', channel: '13', date: '2026-10-28', start_time: '03:00:00', end_time: '03:10:00' }, 'mp4');
    assert.ok(name.endsWith('.mp4'));
    assert.doesNotMatch(name, /[\\/:*?"<>|\x00-\x1f]/);
});

test('existing recordings are not overwritten during default-directory saves', async () => {
    const files = new Set(['recording.mp4', 'recording (1).mp4']);
    const directory = { async getFileHandle(name, options) {
        if (files.has(name)) return { name };
        if (!options?.create) throw new DOMException('', 'NotFoundError');
        files.add(name);
        return { name };
    } };
    assert.equal((await createUniqueFile(directory, 'recording.mp4')).name, 'recording (2).mp4');
    assert.equal(files.size, 3);
});

test('denied folder access fails without choosing another location', async () => {
    await assert.rejects(createUniqueFile({ getFileHandle() {
        throw new DOMException('', 'NotAllowedError');
    } }, 'recording.avi'), { name: 'NotAllowedError' });
});

function transactionalFile() {
    const state = { value: 'existing file', closed: false, aborted: false };
    return { state, handle: { async createWritable() {
        const chunks = [];
        return {
            async write(chunk) { chunks.push(Buffer.from(chunk)); },
            async close() { state.value = Buffer.concat(chunks).toString(); state.closed = true; },
            async abort() { state.aborted = true; },
        };
    } } };
}

test('chunks are committed only after the entire response is received', async () => {
    const { state, handle } = transactionalFile();
    const response = new Response(new ReadableStream({ start(controller) {
        controller.enqueue(new TextEncoder().encode('first '));
        controller.enqueue(new TextEncoder().encode('second'));
        controller.close();
    } }), { headers: { 'Content-Length': '12' } });
    assert.equal(await streamToFile(response, handle), 12);
    assert.equal(state.value, 'first second');
    assert.equal(state.closed, true);
    assert.equal(state.aborted, false);
});

test('truncated response aborts the write and preserves an existing file', async () => {
    const { state, handle } = transactionalFile();
    await assert.rejects(streamToFile(new Response('short', { headers: { 'Content-Length': '100' } }), handle));
    assert.equal(state.value, 'existing file');
    assert.equal(state.closed, false);
    assert.equal(state.aborted, true);
});

test('cancellation aborts the write and preserves the previous file', async () => {
    const { state, handle } = transactionalFile();
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(streamToFile(new Response('data'), handle, () => {}, controller.signal), { name: 'AbortError' });
    assert.equal(state.value, 'existing file');
    assert.equal(state.aborted, true);
});

test('a failed transfer never commits partial data', async () => {
    const { state, handle } = transactionalFile();
    const response = new Response(new ReadableStream({ start(controller) {
        controller.enqueue(new TextEncoder().encode('partial'));
        controller.error(new Error('connection lost'));
    } }));
    await assert.rejects(streamToFile(response, handle), /connection lost/);
    assert.equal(state.value, 'existing file');
    assert.equal(state.aborted, true);
});

test('telemetry formatting reports live download speed and omits anonymization when disabled', () => {
    assert.equal(formatSpeedBps(4.5 * 1048576), '4.5 MB/s');
    assert.equal(formatSpeedBps(512 * 1024), '512 KB/s');

    const plainJob = formatJobTelemetry({
        status: 'processing',
        phase: 'download',
        progress: 37.4,
        anonymized: false,
        speed_bps: 5 * 1048576,
        downloaded_bytes: 25 * 1048576,
        expected_bytes: 75 * 1048576,
        elapsed_seconds: 5,
        download_eta_seconds: 10,
        anonymize_eta_seconds: 0,
        encode_eta_seconds: 1,
        eta_seconds: 11,
    });
    assert.equal(plainJob.percentText, '37.4%');
    assert.equal(plainJob.speedText, '5.0 MB/s');
    assert.match(plainJob.primaryMeta, /25\.0 MB \/ 75\.0 MB/);
    assert.match(plainJob.primaryMeta, /do końca: ok\. 11 s/);
    assert.doesNotMatch(plainJob.primaryMeta, /anonimizacj/i);
    assert.doesNotMatch(plainJob.breakdownMeta, /anonimizacj/i);

    const anonJob = formatJobTelemetry({
        status: 'processing',
        phase: 'download',
        progress: 12.8,
        anonymized: true,
        speed_bps: 4 * 1048576,
        downloaded_bytes: 16 * 1048576,
        expected_bytes: 40 * 1048576,
        elapsed_seconds: 4,
        download_eta_seconds: 6,
        anonymize_eta_seconds: 70,
        encode_eta_seconds: 4,
        eta_seconds: 80,
    });
    assert.equal(anonJob.percentText, '12.8%');
    assert.equal(anonJob.speedText, '4.0 MB/s');
    assert.match(anonJob.breakdownMeta, /anonimizacja i kodowanie: ok\. 1 min 14 s/);
});
