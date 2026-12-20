// wasm-bindgen snippet. Keep Three and all geometry outside the startup graph.
export function mountAvatar(canvas) {
  const motion = matchMedia('(prefers-reduced-motion: reduce)');
  let visible = false, dead = false, pending = false, scene;
  let cap = false, live = false, replay = 0, thrilled = false;
  let frame = 0, last = 0, clock = 0, start = -10;

  function stop() {
    cancelAnimationFrame(frame);
    last = frame = 0;
  }

  function dispose() {
    dead = true;
    stop();
    intersection.disconnect();
    size.disconnect();
    motion.removeEventListener('change', wake);
    document.removeEventListener('visibilitychange', wake);
    canvas.removeEventListener('webglcontextlost', dispose);
    canvas.style.visibility = 'hidden';
    scene?.dispose();
    scene = null;
  }

  function draw(now) {
    frame = 0;
    if (last && now - last < 32) {
      frame = requestAnimationFrame(draw);
      return;
    }
    clock += last ? Math.min(0.08, (now - last) / 1000) : 0;
    last = now;
    try {
      const again = scene.draw(cap, live, clock, clock - start);
      canvas.style.visibility = 'visible';
      if (again) frame = requestAnimationFrame(draw);
      else last = 0;
    } catch {
      dispose();
    }
  }

  async function wake() {
    if (dead) return;
    if (!visible || document.hidden || motion.matches || !canvas.clientWidth) {
      stop();
      start = -10;
      thrilled = false;
      if (motion.matches) canvas.style.visibility = 'hidden';
      return;
    }
    if (pending) return;
    try {
      if (!scene) {
        pending = true;
        const { createAvatar } = await import(new URL('../../../table3d/stratum-avatar.js', import.meta.url));
        if (dead) return;
        const next = await createAvatar(canvas, dispose);
        if (dead) return next.dispose();
        scene = next;
        pending = false;
        return wake();
      }
      if (thrilled) {
        start = clock;
        thrilled = false;
      }
      if (!frame) frame = requestAnimationFrame(draw);
    } catch {
      dispose();
    }
  }

  const size = new ResizeObserver(wake);
  const intersection = new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    wake();
  });
  size.observe(canvas);
  intersection.observe(canvas);
  motion.addEventListener('change', wake);
  document.addEventListener('visibilitychange', wake);
  canvas.addEventListener('webglcontextlost', dispose);
  return {
    dispose,
    set(choice, connected, count) {
      if (choice !== cap) start = -10;
      else if (!choice && connected !== live) start = clock;
      thrilled = choice && count !== replay;
      cap = choice;
      live = connected;
      replay = count;
      wake();
    },
  };
}

export function updateAvatar(handle, cap, live, replay) {
  handle.set(cap, live, replay);
}

export function disposeAvatar(handle) {
  handle.dispose();
}
