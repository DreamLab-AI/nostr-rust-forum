// Browser media adapter only. No network, application state, speech services or storage.
export function media() { return { cancelled: false }; }

function release(m) {
  clearTimeout(m.timer);
  m.stream?.getTracks().forEach(t => t.stop());
  m.stream = null;
}

export function cancelMedia(m) {
  m.cancelled = true;
  release(m);
  if (m.recorder?.state === 'recording') m.recorder.stop();
  m.player?.close().catch(() => {});
}

export async function record(m) {
  if (document.hidden || !globalThis.AudioEncoder || !globalThis.MediaRecorder)
    throw Error('Unsupported capture');
  const stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1 }, video: false });
  m.stream = stream;
  try {
    if (m.cancelled || document.hidden) throw Error('Cancelled');
    const rec = new MediaRecorder(stream, {audioBitsPerSecond: 48000});
    m.recorder = rec;
    const parts = [];
    rec.ondataavailable = e => parts.push(e.data);
    m.blob = new Promise(resolve => {
      rec.onerror = () => { release(m); resolve(null); };
      rec.onstop = () => { release(m); resolve(new Blob(parts)); };
    });
    rec.start();
    // Independent hardware cutoff even if the UI owner is suspended.
    m.timer = setTimeout(() => endRecording(m), 5100);
  } catch (e) { release(m); throw e; }
}

function endRecording(m) {
  if (m.recorder?.state === 'recording') m.recorder.stop();
  release(m);
}

// Chromium records WebM. Decode locally, downmix, then request raw mono
// Opus packets. Never send a WebM blob under an Ogg content type.
export async function finish(m) {
  endRecording(m);
  const blob = await m.blob;
  if (!blob?.size || blob.size > 512000 || m.cancelled) throw Error('Invalid clip');
  const audio = new OfflineAudioContext(1, 1, 48000);
  const decoded = await audio.decodeAudioData(await blob.arrayBuffer());
  if (m.cancelled || decoded.duration > 5.6 || decoded.duration < 0.15) throw Error('Duration');
  const frames = Math.ceil((decoded.length + 312) / 960) * 960;
  const samples = new Float32Array(frames);
  for (let ch = 0; ch < decoded.numberOfChannels; ch++) {
    const src = decoded.getChannelData(ch);
    for (let i = 0; i < src.length; i++) samples[i] += src[i] / decoded.numberOfChannels;
  }
  const packets = [];
  let error;
  const encoder = new AudioEncoder({
    output(chunk) {
      if (chunk.duration !== 20000) { error = Error('Frame size'); return; }
      const data = new Uint8Array(chunk.byteLength);
      chunk.copyTo(data);
      packets.push(data);
    },
    error(e) { error = e; }
  });
  try {
    encoder.configure({ codec: 'opus', numberOfChannels: 1, sampleRate: 48000,
      bitrate: 15000, bitrateMode: 'constant', opus: {frameDuration: 20000} });
    const input = new AudioData({format: 'f32', numberOfChannels: 1, numberOfFrames: frames,
      sampleRate: 48000, timestamp: 0, data: samples});
    try { encoder.encode(input); } finally { input.close(); }
    await encoder.flush();
    if (error || m.cancelled) throw Error('Encoding failed');
    return packets;
  } finally { if (encoder.state !== 'closed') encoder.close(); }
}

export function prepare(m) {
  m.player = new AudioContext();
  return m.player.resume();
}

export async function play(m, wav) {
  const buffer = await m.player.decodeAudioData(wav.slice().buffer);
  if (m.cancelled || document.hidden) throw Error('Cancelled');
  const source = m.player.createBufferSource();
  source.buffer = buffer;
  source.connect(m.player.destination);
  return new Promise(resolve => { source.onended = resolve; source.start(); });
}

export function selectedReply() {
  const s = document.getSelection();
  const output = document.querySelector('[data-session-output]');
  if (!output || s?.rangeCount !== 1 || !output.contains(s.anchorNode) ||
      !output.contains(s.focusNode)) return '';
  return s.toString().trim();
}
