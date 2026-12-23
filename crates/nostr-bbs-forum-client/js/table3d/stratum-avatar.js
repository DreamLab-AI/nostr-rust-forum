// Uses the same pinned WebGPU build and WebGL2 fallback as the poker table.
import * as T from './three.js';
import { createRenderer } from './renderer.js';

const tau = Math.PI * 2;
const V = T.Vector3;
const ease = x => T.MathUtils.smoothstep(x, 0, 1);

function mesh(parent, geometry, material, x = 0, y = 0, z = 0) {
  const m = new T.Mesh(geometry, material);
  m.position.set(x, y, z);
  parent.add(m);
  return m;
}

function group(parent) {
  const g = new T.Group();
  parent.add(g);
  return g;
}

function paint(size, draw) {
  const c = document.createElement('canvas');
  c.width = c.height = size;
  draw(c.getContext('2d'), size);
  const tex = new T.CanvasTexture(c);
  tex.colorSpace = T.SRGBColorSpace;
  return tex;
}

function wash(colors) {
  return paint(256, (ctx, n) => {
    const g = ctx.createRadialGradient(n/2, n/2, 0, n/2, n/2, n/2);
    colors.forEach((c, i) => g.addColorStop(i / (colors.length - 1), c));
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, n, n);
  });
}

function makeCore(root, sphere) {
  const gem = new T.SphereGeometry(1,96,64);
  const vertices = gem.attributes.position;
  const hues = [];
  for (let i=0;i<vertices.count;i++) {
    const z = vertices.getZ(i), y = vertices.getY(i);
    const c = new T.Color(0x602937).lerp(new T.Color(0xfff0bd), ease(.58 + y*.68));
    c.lerp(new T.Color(0xfff2d3), 1-ease(z*2.4));
    hues.push(...c.toArray());
  }
  gem.setAttribute('color',new T.Float32BufferAttribute(hues,3));
  const pearl = mesh(root, gem, new T.MeshStandardMaterial({
    color: 0xffa329, vertexColors:true, roughness: .34, metalness: .3, emissive: 0x531505,
  }));
  const swarm = group(root);
  const glow = wash(['#ffffff', '#ffffff51', '#ffffff0d', '#ffffff01', '#ffffff00']);
  const orbits = [];
  for (let i = 0; i < 3; i++) {
    const plane = group(swarm);
    plane.rotation.set(.92 + .17*i, .17*i, 0, 'ZXY');
    plane.rotation.z = [-.38, .73, 2.0][i];
    const r = 1.41 + .12*i;
    const color = [0xffb543, 0x64dfff, 0xffefce][i];
    mesh(plane, new T.TorusGeometry(r, .006, 5, 144),
      new T.MeshBasicMaterial({ color, transparent: true, opacity: .38 }));
    const ring = group(plane);
    const mat = new T.MeshBasicMaterial({ color });
    const trail = new T.InstancedMesh(sphere, mat, 40);
    ring.add(trail);
    for (let k = 0; k < 40; k++) {
      const a = k < 25 ? -.043*k : k*2.4;
      const s = k < 25 ? .032*(1-k/28) : .016;
      const matrix = new T.Matrix4().makeScale(s,s,s);
      matrix.setPosition((r + (k < 25 ? 0 : .09))*Math.cos(a),
        r*Math.sin(a), k < 25 ? 0 : .26*Math.sin(k));
      trail.setMatrixAt(k, matrix);
    }
    mesh(ring, sphere, mat, r).scale.setScalar(.082);
    const halo = new T.Sprite(new T.SpriteMaterial({
      color, map: glow, transparent: true, blending: T.AdditiveBlending, depthWrite: false,
    }));
    halo.position.x = r;
    halo.scale.setScalar(.86);
    ring.add(halo);
    orbits.push(ring);
  }
  return (live, age) => {
    const progress = ease(age / 1.65);
    const pulse = Math.sin(progress * Math.PI);
    pearl.scale.setScalar(.67 + .09*pulse);
    pearl.material.color.setHex(live ? 0x59dfff : 0xffa329);
    pearl.material.emissive.setHex(live ? 0x063354 : 0x531505);
    swarm.scale.setScalar(1 - .21*pulse);
    orbits.forEach((ring, i) => {
      ring.rotation.z = [.32, 2.85, .03][i] + tau*progress;
    });
    return progress < 1;
  };
}

export async function createAvatar(canvas, lost) {
  const { renderer, backend } = await createRenderer(canvas, { tier: 'low' });
  renderer.onDeviceLost = lost;
  canvas.dataset.backend = backend;
  const scene = new T.Scene();
  const camera = new T.PerspectiveCamera(35, 1, .1, 40);
  const sphere = new T.SphereGeometry(1, 24, 16);
  const core = group(scene);
  const spring = group(scene);
  const orbit = makeCore(core, sphere);
  const space = wash(['#ffc350','#75412a','#1b2333','#0f2032','#081523','#08121f']);
  const cool = wash(['#72edff','#225876','#132f46','#0f2032','#081523','#08121f']);
  const dusk = wash(['#ffda87','#b97c55','#345460','#18323e','#0c1c29']);
  scene.add(new T.HemisphereLight(0xfff5e8, 0xa6dfff, 1.5));
  function light(color, power, x,y,z) {
    const l = new T.DirectionalLight(color, power);
    l.position.set(x,y,z);
    scene.add(l);
  }
  light(0xffe3b0, 3.1, -4,6,4);
  light(0x90dfff, 3.5, 3,2,-4);
  light(0xffba58, 3, -1,1,-3);
  let portrait, width;
  return {
    draw(cap, live, clock, age) {
      const next = Math.min(640, Math.round(canvas.clientWidth * Math.min(devicePixelRatio, 2)));
      if (next !== width) {
        width = next;
        renderer.setSize(width,width,false);
      }
      scene.background = cap ? dusk : live ? cool : space;
      spring.visible = cap;
      core.visible = !cap;
      let moving = true;
      if (cap) {
        portrait ??= makeSpring(spring, sphere);
        portrait(camera, clock, age);
      } else {
        camera.position.set(0,0,6.35);
        camera.lookAt(0,0,0);
        moving = orbit(live, age);
      }
      renderer.render(scene, camera);
      return moving;
    },
    dispose() {
      const resources = new Set([sphere, space, cool, dusk]);
      scene.traverse(o => {
        if (o.isInstancedMesh) o.dispose();
        if (o.geometry && !o.isSprite) resources.add(o.geometry);
        if (o.material) resources.add(o.material);
        if (o.material?.map) resources.add(o.material.map);
      });
      for (const r of resources) r.dispose();
      renderer.dispose();
    },
  };
}

// A loft through crown, cheek, bridge and muzzle. Each section is
// [depth, centre height, half width, half height]. The same surface anchors
// the guard hairs so the silhouette follows the coat around the full orbit.
function coat(parent, sections, count, seed) {
  const profiles = sections.map(([z,y,w,h]) => new T.Vector4(z,y,w,h));
  function sample(t, a) {
    const u = T.MathUtils.clamp(t,0,1)*(profiles.length-1);
    const i = Math.min(Math.floor(u), profiles.length-2);
    const p = profiles[i].clone().lerp(profiles[i+1], u-i);
    const rounded = x => Math.sign(x)*Math.pow(Math.abs(x), .83);
    return new V(p.z*rounded(Math.cos(a)), p.y+p.w*rounded(Math.sin(a)), p.x);
  }
  const pos = [], colors = [], index = [], hairs = [], shades = [];
  function tint(t, a) {
    const upper = Math.sin(a);
    const c = new T.Color(0xa56c42).lerp(new T.Color(0xe2ac69), ease(-upper));
    c.lerp(new T.Color(0x753d21), ease(upper)*.46);
    if (seed === 7) c.lerp(new T.Color(0x472c25), ease((t-.52)*3)*.85);
    return c;
  }
  const steps = 80;
  for (let j = 0; j <= steps; j++) {
    for (let k = 0; k <= steps; k++) {
      const t = j/steps, a = k*tau/steps;
      pos.push(...sample(t,a).toArray());
      colors.push(...tint(t,a).toArray());
      const i = pos.length/3 - 1;
      if (k && j) index.push(i-steps-2,i-steps-1,i, i-steps-2,i,i-1);
    }
  }
  function geometry(vertices, rgb) {
    const g = new T.BufferGeometry();
    g.setAttribute('position', new T.Float32BufferAttribute(vertices,3));
    g.setAttribute('color', new T.Float32BufferAttribute(rgb,3));
    return g;
  }
  const skin = geometry(pos,colors);
  skin.setIndex(index);
  skin.computeVertexNormals();
  mesh(parent, skin, new T.MeshStandardMaterial({vertexColors:true, roughness:.93}));
  let id = seed;
  const random = () => (id = id * 16807 % 2147483647) / 2147483647;
  const sun = new V(-.6,.8,.35).normalize();
  for (let i = 0; i < count; i++) {
    const t = .03 + .96*random(), a = random()*tau;
    const root = sample(t,a);
    const n = sample(t,a+.001).sub(root).cross(sample(t+.001,a).sub(root)).normalize();
    const len = (.45+random()*.7) * (seed === 7 ? .055*(1-.72*t) : .09);
    const end = root.clone().addScaledVector(n,len*.78);
    const rake = seed === 7 ? .25+.72*(1-t) : .85;
    end.z -= len*rake;
    end.y -= len*(.22+.34*random());
    end.x += len*(random()-.5)*.6;
    hairs.push(...root.toArray(),...end.toArray());
    const lit = .42 + Math.max(0,n.dot(sun))*1.12 + .5*Math.max(0,-n.z);
    const c = tint(t,a).multiplyScalar(lit*(.56+random()**3*1.3));
    shades.push(...c.toArray(),...c.multiplyScalar(1.32).toArray());
  }
  parent.add(new T.LineSegments(geometry(hairs,shades),
    new T.LineBasicMaterial({vertexColors:true})));
}

function makeSpring(root, sphere) {
  function oval(parent, color, x,y,z, w,h,d, roughness = .72) {
    const material = new T.MeshStandardMaterial({color, roughness});
    const part = mesh(parent,sphere,material,x,y,z);
    part.scale.set(w,h,d);
    return part;
  }
  function stroke(parent, color, radius, points) {
    const curve = new T.CatmullRomCurve3(points.map(p => new V(...p)));
    return mesh(parent,new T.TubeGeometry(curve,12,radius,5,false),
      new T.MeshBasicMaterial({color}));
  }
  const animal = group(root);
  const head = group(animal);
  head.position.set(0,.76,.43);
  coat(animal, [
    [-1.44,.08,0,0],[-1.35,.08,.39,.37],[-1.13,.08,.62,.58],
    [-.81,.08,.72,.67],[-.4,.08,.75,.71],[0,.08,.7,.67],
    [.4,.14,.62,.68],[.68,.13,.48,.59],[.85,.1,.29,.44],[.94,.08,0,0],
  ], 26000, 11);
  coat(head, [
    [-.63,-.04,0,0],[-.54,-.04,.35,.38],[-.35,-.025,.52,.55],
    [-.08,0,.59,.59],[.16,-.01,.57,.55],[.35,-.04,.53,.48],
    [.55,-.09,.49,.418],[.76,-.113,.455,.377],[.89,-.12,.4,.335],
    [.98,-.12,.28,.26],[1.017,-.12,0,0],
  ], 42000, 7);
  const eyes = [];
  for (const s of [-1,1]) {
    const ear = group(head);
    ear.position.set(s*.43,.46,-.21);
    ear.rotation.z = -s*.46;
    oval(ear,0x562d1c,0,0,0,.144,.183,.081);
    oval(ear,0x2a1616,0,.01,.037,.107,.133,.054);
    oval(ear,0x975238,0,-.032,.068,.073,.062,.028);
    const eye = group(head);
    eyes.push(eye);
    eye.position.set(s*.471,.199,.345);
    eye.rotation.y = s*.96;
    oval(eye,0x65391d,0,0,0,.147,.109,.056);
    oval(eye,0x170e09,0,0,.025,.11,.078,.067,.2);
    oval(eye,0x09080a,0,.006,.051,.082,.062,.05,.14);
    oval(eye,0xffffff,-.023,.032,.093,.017,.015,.009);
    oval(eye,0xffeacc,.045,.018,.092,.007,.007,.006);
    oval(head,0x281a18,s*.147,.048,.934,.159,.095,.075,.36);
    oval(head,0x100c0d,s*.178,.061,1.001,.068,.027,.012,.42).rotation.z = -s*.32;
    oval(head,0x906e5b,s*.15,.106,.995,.028,.007,.006);
    stroke(head,0x251310,.012,[[0,-.231,1.014],[s*.14,-.24,.997],
      [s*.274,-.211,.975],[s*.361,-.151,.924]]);
    for (let j = 0; j < 8; j++) {
      const y = -.04-j*.023;
      stroke(head,j%2 ? 0xceb18c : 0x382921,.0025,
        [[s*.326,y,.94],[s*.49,y+.022,.99],[s*(.64+j*.022),y-.07-.045*Math.sin(j),1.01-j*.035]]);
    }
    oval(animal,0x72422a,s*.365,-.23,.57,.177,.365,.205);
  }
  stroke(head,0x2d1913,.009,[[0,.02,1.009],[0,-.1,1.025],[0,-.23,1.014]]);
  const fruit = group(head);
  fruit.position.set(0,.727,-.015);
  const mandarin = oval(fruit,0xff8607,0,0,0,.222,.177,.224);
  mandarin.material.map = paint(128, (ctx,n) => {
    ctx.fillStyle = '#fff9ea';
    ctx.fillRect(0,0,n,n);
    ctx.fillStyle = '#a5320066';
    for (let i=1;i<2000;i++) ctx.fillRect(i*2.31%n,i*i*.83%n,1,1);
  });
  oval(fruit,0x598524,.095,.188,.02,.137,.034,.058).rotation.z = .32;
  oval(fruit,0x425119,0,.17,0,.025,.054,.024);
  // Paint the sky reflected in broken horizontal bands. A soft contact
  // shadow under the swimmer anchors the body through the camera sweep.
  const water = paint(768, (ctx,n) => {
    const sky = ctx.createLinearGradient(0,0,0,n);
    sky.addColorStop(0,'#06202c');
    sky.addColorStop(.36,'#397580');
    sky.addColorStop(.55,'#15505b');
    sky.addColorStop(1,'#071828');
    ctx.fillStyle = sky;
    ctx.fillRect(0,0,n,n);
    let seed = 17;
    const random = () => (seed = seed * 16807 % 2147483647) / 2147483647;
    for (let i=0; i<18000; i++) {
      const x = random()*n, y = random()*n;
      const gold = Math.abs(x - .36*n + .21*(y-n/2)) < random()*64;
      ctx.fillStyle = gold ? '#ffbc6880' : i%2 ? '#8ce4dc2a' : '#03122140';
      ctx.beginPath();
      ctx.ellipse(x,y,random()*13,random()*1.45,.08*Math.sin(y),0,tau);
      ctx.fill();
    }
    ctx.translate(n/2,n/2);
    ctx.scale(.79,1.23);
    const shade = ctx.createRadialGradient(0,0,22,0,0,106);
    shade.addColorStop(0,'#04131b');
    shade.addColorStop(.42,'#03141ce0');
    shade.addColorStop(1,'#06212c00');
    ctx.fillStyle = shade;
    ctx.fillRect(-110,-110,220,220);
  });
  const pool = mesh(root,new T.CircleGeometry(6,96),
    new T.MeshStandardMaterial({map:water,roughness:.69}),0,-.02,0);
  pool.rotation.x = -Math.PI/2;
  // A broken bank of basalt and rushes gives the orbit depth cues.
  const stone = new T.SphereGeometry(1, 10, 8);
  const bank = new T.InstancedMesh(stone,new T.MeshStandardMaterial({color:0x263744}),58);
  const reed = new T.InstancedMesh(stone,new T.MeshStandardMaterial({color:0x668345}),90);
  root.add(bank,reed);
  const instance = new T.Object3D();
  for (let i=0;i<bank.count;i++) {
    const a = tau*i/bank.count;
    instance.position.set(4.1*Math.sin(a),-.09,4.1*Math.cos(a));
    instance.scale.set(.34+.17*Math.cos(i),.25+.15*Math.sin(i*8),.55);
    instance.rotation.set(0,a,Math.sin(i)*.34);
    instance.updateMatrix();
    bank.setMatrixAt(i,instance.matrix);
  }
  for (let i=0;i<reed.count;i++) {
    const a = 2.4*Math.floor(i/6)+.025*(i%6);
    instance.position.set(3.6*Math.sin(a),.18,3.6*Math.cos(a));
    instance.scale.set(.026,.38+.26*Math.sin(i*7),.048);
    instance.rotation.set(.16,a,Math.cos(i)*.5);
    instance.updateMatrix();
    reed.setMatrixAt(i,instance.matrix);
  }
  const ripples = [];
  for (let j=0;j<7;j++) {
    const ring = mesh(root,new T.TorusGeometry(1,.005,5,100),
      new T.MeshBasicMaterial({color: j%2 ? 0x81d5dc : 0xffd080,transparent:true}),0,0,0);
    ring.rotation.x = Math.PI/2;
    ripples.push(ring);
  }
  const drone = group(root);
  oval(drone,0xffab25,0,0,0,.182,.089,.13);
  oval(drone,0x1a2332,0,-.048,.087,.096,.076,.071);
  oval(drone,0x68e4ff,0,-.05,.147,.044,.043,.021,.18);
  const rotors = [];
  for (const x of [-.21,.21]) for (const z of [-.143,.143]) {
    stroke(drone,0x172531,.028,[[0,0,0],[x*.85,.01,z],[x,.078,z]]);
    const rim = mesh(drone,new T.TorusGeometry(.126,.009,5,32),
      new T.MeshBasicMaterial({color:0xffefbd}),x,.08,z);
    rim.rotation.x = Math.PI/2;
    rotors.push(oval(drone,0x333a40,x,.08,z,.13,.008,.024));
  }

  return (camera, clock, age) => {
    const t = Math.min(4,age);
    const pull = ease(t/.8)*ease((4-t)/.8);
    const yaw = .49 + tau*ease((t-.25)/3.5);
    const tilt = .125+.34*pull;
    const distance = 4.35 + 4.1*pull;
    // Stratum's four-second pullback and three ballistic hops. The camera
    // eases through one revolution while the drone flies twice in reverse.
    const phase = (t*.75)%1;
    const u = T.MathUtils.clamp((phase-.1)/.82,0,1);
    const hop = 4*u*(1-u);
    const breath = Math.sin(clock*1.58);
    animal.position.y = breath*.013 + hop*(.08+.31*pull);
    head.rotation.x = .015*breath - .17*hop;
    head.rotation.z = .065*Math.sin(3*t)*pull;
    head.rotation.y = .04*Math.sin(clock*.93) + .13*pull*Math.sin(t*3);
    animal.scale.x = 1 + .007*breath;
    const blink = Math.pow(Math.max(0,Math.cos(clock*1.38+2)),170);
    for (const eye of eyes) eye.scale.y = (1-.87*blink)*(1-.35*hop);
    fruit.position.y = .727 + hop*.095;
    ripples.forEach((ring,i) => {
      const f = ((i + clock*.32 + 3*(t/4)) % 7)/7;
      ring.scale.set( .69+2.4*f, 1.31+2.4*f, 1);
      ring.material.opacity = .29*(1-f);
    });
    const a = .92-tau*t*.5;
    drone.visible = pull > 0;
    drone.scale.setScalar(pull);
    drone.position.set(Math.sin(a)*1.65,1.53+.26*Math.sin(4*t),Math.cos(a)*1.65);
    drone.rotation.set(.16,a+Math.PI,.18);
    for (const r of rotors) r.rotation.y = t*58;
    const target = new V(0,.73,.4*(1-pull));
    camera.position.setFromSphericalCoords(distance,Math.PI/2-tilt,yaw).add(target);
    camera.lookAt(target);
  };
}
