import * as T from 'three';
import { RoundedBoxGeometry } from 'three/examples/jsm/geometries/RoundedBoxGeometry.js';
import type { DecisionLevel } from '@vajra/shared-types';
import { decisions } from '@/lib/samples';

// Only state and a synthetic example index enter this scene. Keep message contents in the DOM.
export function mount(host: HTMLElement, canvas: HTMLCanvasElement) {
  const renderer = new T.WebGLRenderer({ canvas, alpha: true, antialias: true });

  renderer.setPixelRatio(Math.min(devicePixelRatio + 0.45, 1.85));
  const scene = new T.Scene();
  const camera = new T.OrthographicCamera(-4.5, 4.5, 3.75, -3.75, 0.1, 80);
  camera.position.set(5, 6.6, 13);
  camera.lookAt(0, 1.42, 0);
  const chassis = new T.Group();
  scene.add(chassis);
  const paint = (color: string, roughness = 0.44, metalness = 0.08) =>
    new T.MeshStandardMaterial({ color, roughness, metalness });
  const enamel = paint('#24664e'),
    pine = paint('#103f32'),
    shadow = paint('#061713'),
    alloy = paint('#a8b9b0', 0.25, 0.42),
    acid = paint('#d2f763');
  const box = (
    w: number,
    h: number,
    d: number,
    r: number,
    x: number,
    y: number,
    z: number,
    mat: T.Material,
  ) => {
    const mesh = new T.Mesh(new RoundedBoxGeometry(w, h, d, 4, r), mat);
    mesh.position.set(x, y, z);
    chassis.add(mesh);
    return mesh;
  };
  const drum = (
    radius: number,
    h: number,
    x: number,
    y: number,
    z: number,
    mat: T.MeshStandardMaterial,
  ) => {
    const m = new T.Mesh(new T.CylinderGeometry(radius, radius, h, 64), mat);
    m.position.set(x, y, z);
    chassis.add(m);
    return m;
  };
  const makeTexture = (w: number, h: number) => {
    const c = document.createElement('canvas');
    c.width = w;
    c.height = h;
    const tex = new T.CanvasTexture(c);
    tex.colorSpace = T.SRGBColorSpace;
    tex.anisotropy = 4;
    const ctx = c.getContext('2d');
    if (!ctx) throw new Error('Canvas unavailable');
    return { tex, ctx };
  };
  const decal = (
    text: string,
    w: number,
    h: number,
    x: number,
    y: number,
    z: number,
    top = false,
  ) => {
    const { ctx, tex } = makeTexture(768, 160);
    ctx.fillStyle = '#e9ebd7';
    ctx.font = 'bold 126px Arial';
    ctx.textAlign = 'center';
    ctx.fillText(text, 384, 130);
    const m = new T.Mesh(
      new T.PlaneGeometry(w, h),
      new T.MeshBasicMaterial({ transparent: true, map: tex }),
    );
    m.position.set(x, y, z);
    if (top) m.rotation.x = -Math.PI / 2;
    chassis.add(m);
  };
  // Rubber foot, reveal, rounded die-cast housing, feed channel and platen.
  box(5.54, 0.35, 3.26, 0.16, 0, -0.67, 0, shadow);
  box(5.85, 0.7, 3.55, 0.26, 0, -0.29, 0, pine);
  box(5.8, 0.16, 3.52, 0.075, 0, 0.02, 0, shadow);
  box(5.93, 0.94, 3.62, 0.29, 0, 0.55, 0, enamel);
  box(5.53, 0.06, 1.28, 0.03, 0, 1.02, -0.51, pine);
  box(4.64, 0.085, 0.55, 0.04, -0.16, 1.065, -0.41, shadow);
  box(4.36, 0.04, 0.065, 0.015, -0.16, 1.107, -0.145, alloy);
  for (const x of [-2.54, 2.22]) {
    box(0.19, 0.13, 0.63, 0.05, x, 1.115, -0.41, alloy);
  }
  for (let i = 0; i < 12; i++) box(0.052, 0.027, 0.44, 0.012, -2.32 + i * 0.106, 1.02, 0.86, pine);
  box(1.78, 0.044, 0.57, 0.022, 0.08, 1.03, 0.86, pine);
  for (let i = 0; i < 15; i++)
    box(
      0.052,
      0.037,
      i % 3 === 0 ? 0.31 : 0.17,
      0.015,
      -0.6 + i * 0.098,
      1.052,
      0.86,
      i < 5 ? acid : enamel,
    );
  drum(0.47, 0.12, 1.98, 1.035, 0.82, shadow);
  drum(0.414, 0.1, 1.98, 1.112, 0.82, pine);
  const button = drum(0.38, 0.18, 1.98, 1.21, 0.82, acid);
  for (let i = 0; i < 15; i++) box(0.047, 0.36, 0.05, 0.02, 0.91 + i * 0.099, 0.55, 1.803, pine);
  decal('VAJRA', 1.94, 0.34, -1.57, 0.57, 1.815);
  const lamp = drum(0.085, 0.05, 0.51, 0.55, 1.82, acid.clone());
  lamp.rotation.x = Math.PI / 2;
  for (let i = 0; i < 12; i++) box(0.045, 0.4, 0.064, 0.02, 2.96, 0.55, -0.96 + i * 0.145, pine);
  const knob = drum(0.41, 0.3, 3.02, 0.52, -0.48, shadow);
  knob.rotation.z = Math.PI / 2;
  const cap = drum(0.34, 0.06, 3.19, 0.52, -0.48, alloy);
  cap.rotation.z = Math.PI / 2;
  for (let j = 0; j < 38; j++) {
    const a = (j / 38) * Math.PI * 2;
    box(0.21, 0.04, 0.04, 0.01, 3.05, 0.52 + Math.cos(a) * 0.41, -0.48 + Math.sin(a) * 0.41, pine);
  }
  // Curl the paper forward at the torn edge. A gradient supplies contact shade in the slot.
  const { ctx, tex } = makeTexture(1024, 912);
  const paperGeo = new T.PlaneGeometry(3.98, 3.43, 108, 72);
  const pos = paperGeo.getAttribute('position');
  // Feed a constant-size print through the slot instead of stretching the lettering.
  const uv = paperGeo.getAttribute('uv');
  function feed(length: number) {
    for (let i = 0; i < pos.count; i++) {
      const t = Math.max(0, uv.getY(i) + length - 1);
      pos.setY(i, 3.58 * t - (uv.getY(i) > 0.999 && i % 2 === 0 ? 0.048 : 0));
      pos.setZ(i, -0.89 * Math.sin(t * 2.85) + 0.55 * Math.pow(t, 7));
    }
    pos.needsUpdate = true;
  }
  feed(1);
  const slip = new T.Mesh(paperGeo, new T.MeshBasicMaterial({ map: tex, side: T.DoubleSide }));
  slip.position.set(-0.16, 1.09, -0.4);
  chassis.add(slip);
  const key = new T.DirectionalLight('#fff9e5', 2.55);
  key.position.set(-4, 7, 4);
  scene.add(key);
  const rim = new T.DirectionalLight('#efffff', 2.6);
  rim.position.set(4, 4, -5);
  scene.add(rim);
  scene.add(new T.HemisphereLight('#fffdf8', '#b1bca0', 1.52));
  const reduce = matchMedia('(prefers-reduced-motion: reduce)');
  let frame = 0;
  const draw = () => {
    renderer.render(scene, camera);
  };
  const resize = () => {
    renderer.setSize(host.clientWidth, host.clientHeight, false);
    draw();
  };
  const observer = new ResizeObserver(resize);
  observer.observe(host);
  host.append(canvas);
  resize();
  host.classList.add('ready');
  const lose = () => {
    canvas.hidden = true;
    host.classList.remove('ready');
  };
  canvas.addEventListener('webglcontextlost', lose);
  let first = true;
  function print(decision: DecisionLevel | undefined, step: number) {
    const grad = ctx.createLinearGradient(0, 0, 0, 912);
    for (const [offset, color] of [
      [0, '#e0dfd1'],
      [0.09, '#fbfaf4'],
      [0.36, '#ffffff'],
      [0.78, '#f9f7ec'],
      [0.96, '#d8dace'],
      [1, '#969a89'],
    ] as const)
      grad.addColorStop(offset, color);
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 1024, 912);
    ctx.fillStyle = '#193c32';
    ctx.font = 'bold 38px monospace';
    ctx.fillText('VAJRA  /  LOCAL', 78, 154);
    for (let i = 0; i < 36; i++) ctx.fillRect(703 + i * 6, 112, i % 3 === 0 ? 5 : 2, 54);
    ctx.fillRect(78, 207, 860, 3);
    ctx.font = 'bold 81px Arial';
    ctx.fillText(decision ? decisions[decision] : 'Ready', 75, 331, 868);
    const masked = decision === 'ALLOW_REDACTED';
    if (step === 0 && masked) {
      ctx.font = '69px Georgia';
      ctx.fillText('Move my visit to', 78, 484);
      ctx.fillText('Friday. Call', 78, 583);
      ctx.fillRect(433, 527, 474, 62);
    } else {
      for (const [i, length] of [794, 640, 740].entries()) {
        ctx.fillStyle = '#b6c0b8';
        ctx.fillRect(82, 424 + i * 76, length, 32);
      }
      ctx.fillStyle = '#163c31';
      if (masked) ctx.fillRect(390, 491, 350, 50);
      if (decision === 'BLOCK' || decision === 'REQUIRE_HUMAN_APPROVAL') {
        ctx.fillStyle = decision === 'BLOCK' ? '#902435' : '#8a4c12';
        ctx.fillRect(77, 399, 865, 238);
        ctx.fillStyle = '#fff';
        ctx.font = 'bold 60px monospace';
        ctx.fillText('NO OUTPUT', 330, 542);
      }
    }
    ctx.fillStyle = '#62766a';
    for (let i = 0; i < 43; i++) ctx.fillRect(80 + i * 20, 710, 12, 4);
    ctx.font = '34px monospace';
    ctx.fillText('PREVIEW ONLY', 78, 787);
    tex.needsUpdate = true;
    lamp.material.color.set(
      decision === 'BLOCK'
        ? '#ff7152'
        : decision === 'REQUIRE_HUMAN_APPROVAL'
          ? '#ffbd37'
          : '#d2f763',
    );
    cancelAnimationFrame(frame);
    const start = performance.now();
    const run = (now: number) => {
      const t = first || reduce.matches ? 1 : Math.min(1, (now - start) / 510);
      feed(1 - 0.92 * (1 - t) ** 3);
      button.position.y = 1.21 - 0.102 * Math.sin(Math.min(1, t * 3) * Math.PI);
      draw();
      if (t < 1) frame = requestAnimationFrame(run);
    };
    run(start);
    first = false;
  }
  return {
    print,
    dispose() {
      cancelAnimationFrame(frame);
      observer.disconnect();
      canvas.removeEventListener('webglcontextlost', lose);
      chassis.traverse((o) => {
        if (o instanceof T.Mesh) {
          (o.geometry as T.BufferGeometry).dispose();
          const mat = o.material as T.MeshBasicMaterial;
          mat.map?.dispose();
          mat.dispose();
        }
      });
      renderer.dispose();
      canvas.remove();
      lose();
    },
  };
}
