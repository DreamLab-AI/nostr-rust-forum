// BBS Web Speech bindings. No network client, terminal access or provider selection.
export function browserJob() {
  return { cancelled: false };
}

export function abortBrowser(job) {
  job.cancelled = true;
  job.abort?.();
}

export function stopBrowser(job) {
  try { job.recognition?.stop(); } catch { abortBrowser(job); }
}

export function recogniseBrowser(job) {
  return new Promise((resolve, reject) => {
    const Recognition = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!Recognition || job.cancelled || document.hidden) return reject();
    const rec = job.recognition = new Recognition();
    let transcript = '';
    rec.continuous = false;
    rec.interimResults = false;
    rec.lang = 'en-GB';
    const clear = () => {
      rec.onend = rec.onerror = rec.onresult = null;
      job.abort = job.recognition = null;
    };
    job.abort = () => {
      clear();
      try { rec.abort(); } finally { reject(); }
    };
    rec.onresult = event => {
      transcript = Array.from(event.results, item => item[0].transcript).join(' ');
    };
    rec.onerror = () => { clear(); reject(); };
    rec.onend = () => { clear(); resolve(transcript); };
    rec.start();
  });
}

export function speakBrowser(job, text) {
  return new Promise((resolve, reject) => {
    const synth = window.speechSynthesis;
    if (!synth || job.cancelled || document.hidden || synth.pending || synth.speaking) return reject();
    const utterance = new SpeechSynthesisUtterance(text);
    const clear = () => {
      utterance.onend = utterance.onerror = job.abort = null;
    };
    job.abort = () => {
      clear();
      try { synth.cancel(); } finally { reject(); }
    };
    utterance.onend = () => { clear(); resolve(); };
    utterance.onerror = () => { clear(); reject(); };
    synth.speak(utterance);
  });
}
