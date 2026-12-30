// Open Server Firewall (OSFW) — Hyper-Real Tier-4 Data Center Defense Hall
// Cinema-grade Three.js WebGL PBR showcase:
//   - Always-dark high-contrast obsidian studio so reflections, bloom, Fresnel & LEDs POP
//   - Real Planar Floor Mirror Reflection (THREE.Reflector) under glossy Sobel-normal slate floor
//   - Overhead architectural linear light strips reflecting crisply onto wet obsidian tiles
//   - 2 full receding aisles + circular ring of multi-part Server Racks (fronts ALWAYS face viewer!)
//     with procedural blade bays, glowing telemetry LEDs, tinted glass doors & spinning fans
//   - Sculpted Titanium Firewall Arch / Vertical Optical Inspection Gate with pulsing scanner plane
//   - Glowing fiber-optic conduit bundles along the floor with animated light-pulse data beads
//   - Curved ballistic attack beams intercepted by a GLSL Fresnel Energy Barrier + 320 spark bursts
//   - PMREMGenerator + RoomEnvironment IBL + EffectComposer + UnrealBloomPass + OutputPass
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { Reflector } from 'three/addons/objects/Reflector.js';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { OutputPass } from 'three/addons/postprocessing/OutputPass.js';

let activeCleanup = null;

function heightToNormal(heightCanvas, strength) {
  const w = heightCanvas.width, h = heightCanvas.height;
  const src = heightCanvas.getContext('2d').getImageData(0, 0, w, h).data;
  const out = document.createElement('canvas');
  out.width = w; out.height = h;
  const octx = out.getContext('2d');
  const dst = octx.createImageData(w, h);
  const d = dst.data;
  const px = (x, y) => src[(((y + h) % h) * w + ((x + w) % w)) * 4] / 255;
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const dx = (px(x + 1, y - 1) + 2 * px(x + 1, y) + px(x + 1, y + 1)) - (px(x - 1, y - 1) + 2 * px(x - 1, y) + px(x - 1, y + 1));
      const dy = (px(x - 1, y + 1) + 2 * px(x, y + 1) + px(x + 1, y + 1)) - (px(x - 1, y - 1) + 2 * px(x, y - 1) + px(x + 1, y - 1));
      let nx = -dx * strength, ny = -dy * strength, nz = 1.0;
      const len = Math.hypot(nx, ny, nz) || 1;
      nx /= len; ny /= len; nz /= len;
      const i = (y * w + x) * 4;
      d[i] = Math.floor((nx * 0.5 + 0.5) * 255);
      d[i + 1] = Math.floor((ny * 0.5 + 0.5) * 255);
      d[i + 2] = Math.floor((nz * 0.5 + 0.5) * 255);
      d[i + 3] = 255;
    }
  }
  octx.putImageData(dst, 0, 0);
  const tex = new THREE.CanvasTexture(out);
  tex.wrapS = tex.wrapT = THREE.RepeatWrapping;
  return tex;
}

function makeFloorMaps() {
  const hc = document.createElement('canvas');
  hc.width = 512; hc.height = 512;
  const hctx = hc.getContext('2d');
  hctx.fillStyle = '#dcdcdc';
  hctx.fillRect(0, 0, 512, 512);
  for (let i = 0; i < 4000; i++) {
    const v = 205 + Math.floor(Math.random() * 35);
    hctx.fillStyle = `rgb(${v},${v},${v})`;
    hctx.fillRect(Math.random() * 512, Math.random() * 512, 2, 2);
  }
  // Raised-floor data center perforated tile seams
  hctx.fillStyle = '#252525';
  for (let p = 0; p < 512; p += 128) {
    hctx.fillRect(p, 0, 3, 512);
    hctx.fillRect(0, p, 512, 3);
  }
  const normalMap = heightToNormal(hc, 2.4);
  normalMap.repeat.set(14, 14);

  const rc = document.createElement('canvas');
  rc.width = 256; rc.height = 256;
  const rctx = rc.getContext('2d');
  rctx.fillStyle = '#383838';
  rctx.fillRect(0, 0, 256, 256);
  for (let i = 0; i < 900; i++) {
    const v = 24 + Math.floor(Math.random() * 62);
    rctx.fillStyle = `rgb(${v},${v},${v})`;
    rctx.fillRect(Math.random() * 256, Math.random() * 256, 10, 10);
  }
  const roughnessMap = new THREE.CanvasTexture(rc);
  roughnessMap.wrapS = roughnessMap.wrapT = THREE.RepeatWrapping;
  roughnessMap.repeat.set(14, 14);
  return { normalMap, roughnessMap };
}

function makeServerRackMaps(primaryHex, secondaryHex) {
  const cm = document.createElement('canvas');
  cm.width = 256; cm.height = 512;
  const ctx = cm.getContext('2d');
  const ce = document.createElement('canvas');
  ce.width = 256; ce.height = 512;
  const ectx = ce.getContext('2d');

  ctx.fillStyle = '#111827';
  ctx.fillRect(0, 0, 256, 512);
  ectx.fillStyle = '#000000';
  ectx.fillRect(0, 0, 256, 512);

  // Outer anodized bezel frame
  ctx.strokeStyle = '#475569';
  ctx.lineWidth = 10;
  ctx.strokeRect(5, 5, 246, 502);

  // 10 crisp 1U/2U blade chassis slots
  for (let u = 0; u < 10; u++) {
    const y = 18 + u * 47.5;
    ctx.fillStyle = u % 2 === 0 ? '#1e293b' : '#182234';
    ctx.fillRect(16, y, 224, 41);
    ctx.strokeStyle = '#334155';
    ctx.lineWidth = 1.5;
    ctx.strokeRect(16, y, 224, 41);

    // Hex-vent mesh dots
    ctx.fillStyle = '#090f1d';
    for (let gx = 0; gx < 10; gx++) {
      ctx.fillRect(26 + gx * 10, y + 9, 5, 23);
    }

    // Hot-swap NVMe bays
    ctx.fillStyle = '#293548';
    ctx.fillRect(136, y + 7, 56, 27);
    ctx.fillStyle = '#090f1d';
    ctx.fillRect(141, y + 11, 20, 19);
    ctx.fillRect(166, y + 11, 20, 19);

    // High-visibility glowing LED telemetry banks
    const c1 = u === 2 || u === 6 ? secondaryHex : primaryHex;
    ectx.fillStyle = c1; ectx.fillRect(202, y + 11, 24, 5);
    ctx.fillStyle = c1; ctx.fillRect(202, y + 11, 24, 5);

    const c2 = u % 3 === 0 ? '#38bdf8' : c1;
    ectx.fillStyle = c2; ectx.fillRect(202, y + 21, 9, 5);
    ctx.fillStyle = c2; ctx.fillRect(202, y + 21, 9, 5);
    if (u % 2 === 0) {
      ectx.fillStyle = '#fbbf24'; ectx.fillRect(216, y + 21, 8, 5);
      ctx.fillStyle = '#fbbf24'; ctx.fillRect(216, y + 21, 8, 5);
    }
    if (u % 4 === 1) {
      ectx.fillStyle = '#10b981'; ectx.fillRect(143, y + 13, 4, 15);
      ctx.fillStyle = '#10b981'; ctx.fillRect(143, y + 13, 4, 15);
    }
  }

  const map = new THREE.CanvasTexture(cm);
  map.colorSpace = THREE.SRGBColorSpace;
  const emissiveMap = new THREE.CanvasTexture(ce);
  emissiveMap.colorSpace = THREE.SRGBColorSpace;
  return { map, emissiveMap };
}

function makeBrushedMetal() {
  const c = document.createElement('canvas');
  c.width = 256; c.height = 256;
  const ctx = c.getContext('2d');
  ctx.fillStyle = '#334155';
  ctx.fillRect(0, 0, 256, 256);
  const h = document.createElement('canvas');
  h.width = 256; h.height = 256;
  const hctx = h.getContext('2d');
  hctx.fillStyle = '#808080';
  hctx.fillRect(0, 0, 256, 256);
  for (let y = 0; y < 256; y++) {
    const a = Math.random() * 0.1;
    ctx.fillStyle = `rgba(255,255,255,${a})`;
    ctx.fillRect(0, y, 256, 1);
    const hv = 95 + Math.floor(Math.random() * 70);
    hctx.fillStyle = `rgb(${hv},${hv},${hv})`;
    hctx.fillRect(0, y, 256, 1);
  }
  const map = new THREE.CanvasTexture(c);
  map.colorSpace = THREE.SRGBColorSpace;
  const normalMap = heightToNormal(h, 1.4);
  return { map, normalMap };
}

// --- Custom GLSL Hex-Grid Optical Firewall Curtain Shader ---
function makeBarrierShader() {
  return new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    side: THREE.DoubleSide,
    blending: THREE.AdditiveBlending,
    uniforms: {
      uTime: { value: 0 },
      uColor: { value: new THREE.Color(0x38bdf8) },
      uHitPos: { value: new THREE.Vector3(0, 20, 0) },
      uHitTime: { value: 10.0 },
    },
    vertexShader: `
      varying vec3 vNormal;
      varying vec3 vViewPos;
      varying vec3 vLocalPos;
      void main() {
        vLocalPos = position;
        vNormal = normalize(normalMatrix * normal);
        vec4 mv = modelViewMatrix * vec4(position, 1.0);
        vViewPos = -mv.xyz;
        gl_Position = projectionMatrix * mv;
      }
    `,
    fragmentShader: `
      uniform float uTime;
      uniform vec3 uColor;
      uniform vec3 uHitPos;
      uniform float uHitTime;
      varying vec3 vNormal;
      varying vec3 vViewPos;
      varying vec3 vLocalPos;

      float hexDist(vec2 p) {
        p = abs(p);
        float c = dot(p, normalize(vec2(1.0, 1.73205)));
        return max(c, p.x);
      }

      void main() {
        vec3 n = normalize(vNormal);
        vec3 v = normalize(vViewPos);
        float fresnel = pow(1.0 - max(abs(dot(n, v)), 0.0), 2.5);

        // Animated hex lattice
        vec2 uv = vec2(atan(vLocalPos.x, vLocalPos.z) * 4.5, vLocalPos.y * 4.0);
        vec2 r = vec2(1.0, 1.73205);
        vec2 h = r * 0.5;
        vec2 a = mod(uv, r) - h;
        vec2 b = mod(uv - h, r) - h;
        vec2 gv = length(a) < length(b) ? a : b;
        float hd = hexDist(gv);
        float hexEdge = smoothstep(0.42, 0.49, hd);

        // Traveling scan wave
        float scan = smoothstep(0.92, 1.0, sin(vLocalPos.y * 4.6 - uTime * 2.4));

        // 3D Impact ripple
        float d = length(vLocalPos - uHitPos);
        float ripple = smoothstep(0.28, 0.0, abs(d - uHitTime * 2.8)) * max(0.0, 1.0 - uHitTime * 0.85);
        vec3 hitCol = vec3(1.0, 0.22, 0.42) * ripple * 2.8;

        vec3 col = uColor * (fresnel * 1.1 + hexEdge * 0.32 + scan * 0.55) + hitCol;
        float alpha = clamp(fresnel * 0.72 + hexEdge * 0.26 + scan * 0.35 + ripple * 0.95, 0.0, 0.95);
        gl_FragColor = vec4(col, alpha);
      }
    `,
  });
}

export function mountOSFWVault() {
  if (activeCleanup) {
    activeCleanup();
    activeCleanup = null;
  }
  const stage = document.getElementById('fortressStage');
  const canvas = document.getElementById('fortressCanvas');
  if (!stage || !canvas) return;

  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas, antialias: true, powerPreference: 'high-performance' });
  } catch {
    stage.innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:100%;font-family:monospace;font-size:12px;color:#94a3b8;padding:24px;text-align:center">WebGL unavailable — inspect the live packet trace above.</div>';
    return;
  }

  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.18;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFSoftShadowMap;

  // Always-dark obsidian studio so PBR metal reflections, LEDs, Reflector & bloom look hyper-real
  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x040811);
  scene.fog = new THREE.FogExp2(0x040811, 0.042);

  const pmrem = new THREE.PMREMGenerator(renderer);
  const envTex = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environment = envTex;

  const camera = new THREE.PerspectiveCamera(40, 16 / 9, 0.1, 120);
  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true;
  controls.dampingFactor = 0.055;
  controls.enableZoom = false;
  controls.enablePan = false;
  controls.minPolarAngle = 0.25;
  controls.maxPolarAngle = Math.PI * 0.47;
  controls.target.set(0, 1.45, 0);

  const composer = new EffectComposer(renderer);
  composer.addPass(new RenderPass(scene, camera));
  const bloomPass = new UnrealBloomPass(new THREE.Vector2(1280, 580), 0.55, 0.48, 0.62);
  composer.addPass(bloomPass);
  composer.addPass(new OutputPass());

  let camPreset = 'orbit';
  const desiredCamPos = new THREE.Vector3(6.2, 2.85, 8.2);
  let lerpCamera = false;

  function applyResponsiveCamera(snap) {
    const w = stage.clientWidth || 1280;
    const h = stage.clientHeight || 580;
    const aspect = w / Math.max(1, h);
    const scale = aspect < 1.1 ? 1.72 : (aspect < 1.45 ? 1.24 : 1.0);
    let base;
    if (camPreset === 'top') base = new THREE.Vector3(0.2, 10.6, 5.2);
    else if (camPreset === 'close') base = new THREE.Vector3(3.4, 2.1, 4.6);
    else base = new THREE.Vector3(6.1, 2.75, 8.1);
    desiredCamPos.copy(base).multiplyScalar(scale);
    if (snap) {
      camera.position.copy(desiredCamPos);
      controls.update();
    } else {
      lerpCamera = true;
    }
    camera.aspect = aspect;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h, false);
    composer.setSize(w, h);
    bloomPass.resolution.set(w, h);
  }

  // Dramatic Data Center Lighting
  scene.add(new THREE.HemisphereLight(0x93c5fd, 0x0f172a, 0.65));
  const keyLight = new THREE.DirectionalLight(0xe0f2fe, 1.9);
  keyLight.position.set(6, 11, 8);
  keyLight.castShadow = true;
  keyLight.shadow.mapSize.set(2048, 2048);
  keyLight.shadow.camera.near = 2; keyLight.shadow.camera.far = 30;
  keyLight.shadow.camera.left = -9; keyLight.shadow.camera.right = 9;
  keyLight.shadow.camera.top = 9; keyLight.shadow.camera.bottom = -9;
  keyLight.shadow.bias = -0.0004;
  scene.add(keyLight);

  const blueSpot = new THREE.PointLight(0x38bdf8, 36, 18, 2);
  blueSpot.position.set(-4.5, 4.4, 3.2);
  scene.add(blueSpot);
  const emeraldSpot = new THREE.PointLight(0x10b981, 26, 16, 2);
  emeraldSpot.position.set(4.8, 3.4, -2.8);
  scene.add(emeraldSpot);
  const coreGlow = new THREE.PointLight(0x3b82f6, 24, 10, 2);
  coreGlow.position.set(0, 1.95, 0);
  scene.add(coreGlow);

  // Real Planar Mirror Reflection Floor + Glossy Sobel-Normal Obsidian Tiles
  const reflector = new Reflector(new THREE.PlaneGeometry(38, 38), {
    clipBias: 0.003,
    textureWidth: 640,
    textureHeight: 640,
    color: 0x5c7399,
  });
  reflector.rotation.x = -Math.PI / 2;
  reflector.position.y = -0.01;
  scene.add(reflector);

  const floorMaps = makeFloorMaps();
  const floor = new THREE.Mesh(
    new THREE.PlaneGeometry(56, 56),
    new THREE.MeshStandardMaterial({
      color: 0x091121,
      normalMap: floorMaps.normalMap,
      normalScale: new THREE.Vector2(0.55, 0.55),
      roughnessMap: floorMaps.roughnessMap,
      roughness: 0.28,
      metalness: 0.35,
      transparent: true,
      opacity: 0.58,
    })
  );
  floor.rotation.x = -Math.PI / 2;
  floor.receiveShadow = true;
  scene.add(floor);

  // Shared Metal & Emissive Materials
  const metalMaps = makeBrushedMetal();
  const chassisMat = new THREE.MeshStandardMaterial({
    map: metalMaps.map,
    normalMap: metalMaps.normalMap,
    normalScale: new THREE.Vector2(0.45, 0.45),
    metalness: 0.88,
    roughness: 0.26,
  });
  const glowBlue = new THREE.MeshStandardMaterial({ color: 0x38bdf8, emissive: 0x0ea5e9, emissiveIntensity: 2.3, roughness: 0.15 });
  const glowCobalt = new THREE.MeshStandardMaterial({ color: 0x60a5fa, emissive: 0x2563eb, emissiveIntensity: 2.1, roughness: 0.15 });
  const glowEmerald = new THREE.MeshStandardMaterial({ color: 0x34d399, emissive: 0x059669, emissiveIntensity: 2.1, roughness: 0.18 });
  const glassDoorMat = new THREE.MeshPhysicalMaterial({
    color: 0x93c5fd, transparent: true, opacity: 0.14, roughness: 0.06, metalness: 0.1, clearcoat: 1.0,
  });

  // Overhead Architectural Linear LED Light Strips (reflect crisply in wet obsidian floor!)
  for (let l = -2; l <= 2; l++) {
    const strip = new THREE.Mesh(
      new THREE.BoxGeometry(0.08, 0.04, 16),
      l % 2 === 0 ? glowBlue : glowEmerald
    );
    strip.position.set(l * 2.8, 5.2, 0);
    scene.add(strip);
  }

  // Build Detailed Enterprise Server Rack Helper (Front LED panel faces +Z!)
  const rackTexturesA = makeServerRackMaps('#38bdf8', '#10b981');
  const rackTexturesB = makeServerRackMaps('#60a5fa', '#fbbf24');
  const faceMatA = new THREE.MeshStandardMaterial({
    map: rackTexturesA.map, emissiveMap: rackTexturesA.emissiveMap, emissive: 0xffffff,
    emissiveIntensity: 1.85, metalness: 0.65, roughness: 0.3,
  });
  const faceMatB = new THREE.MeshStandardMaterial({
    map: rackTexturesB.map, emissiveMap: rackTexturesB.emissiveMap, emissive: 0xffffff,
    emissiveIntensity: 1.75, metalness: 0.65, roughness: 0.3,
  });

  function buildRack(variant) {
    const g = new THREE.Group();
    const plinth = new THREE.Mesh(new THREE.BoxGeometry(0.92, 0.1, 0.72), chassisMat);
    plinth.position.y = 0.05; plinth.castShadow = true; plinth.receiveShadow = true; g.add(plinth);
    const body = new THREE.Mesh(
      new THREE.BoxGeometry(0.82, 2.15, 0.64),
      [chassisMat, chassisMat, chassisMat, chassisMat, variant === 0 ? faceMatA : faceMatB, chassisMat]
    );
    body.position.y = 1.18; body.castShadow = true; body.receiveShadow = true; g.add(body);
    const glass = new THREE.Mesh(new THREE.BoxGeometry(0.76, 2.04, 0.02), glassDoorMat);
    glass.position.set(0, 1.18, 0.335); g.add(glass);
    const crown = new THREE.Mesh(new THREE.BoxGeometry(0.88, 0.08, 0.7), chassisMat);
    crown.position.y = 2.29; g.add(crown);
    const ledBar = new THREE.Mesh(new THREE.BoxGeometry(0.66, 0.032, 0.04), variant === 0 ? glowBlue : glowEmerald);
    ledBar.position.set(0, 2.34, 0.28); g.add(ledBar);
    return g;
  }

  // Two Receding Tier-4 Data Center Server Aisles (facing inward toward central Firewall Core!)
  const aisleGroup = new THREE.Group();
  for (let row = -3; row <= 3; row++) {
    if (Math.abs(row) === 0) continue; // open cross-corridor around Firewall Gate
    const z = row * 1.48;
    const leftRack = buildRack(Math.abs(row) % 2);
    leftRack.position.set(-4.35, 0, z);
    leftRack.rotation.y = Math.PI / 2; // faces +X toward center corridor & viewer
    aisleGroup.add(leftRack);

    const rightRack = buildRack((Math.abs(row) + 1) % 2);
    rightRack.position.set(4.35, 0, z);
    rightRack.rotation.y = -Math.PI / 2; // faces -X toward center corridor & viewer
    aisleGroup.add(rightRack);
  }
  scene.add(aisleGroup);

  // 4 Angled Hero Edge Racks right around the Central Platform (FRONT FACES POINT OUTWARD TOWARD VIEWER!)
  const heroAngles = [0.68, 2.46, -0.68, -2.46];
  const fiberBeads = [];
  heroAngles.forEach((ang, idx) => {
    const rad = 3.15;
    const rx = Math.cos(ang) * rad, rz = Math.sin(ang) * rad;
    const r = buildRack(idx % 2);
    r.scale.setScalar(0.76);
    r.position.set(rx, 0, rz);
    // Outward-facing rotation so camera always sees the glowing glass blade fronts!
    r.rotation.y = Math.atan2(rx, rz);
    scene.add(r);

    // Optical fiber conduit running from rack into central Firewall Core
    const curve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(rx * 0.86, 0.14, rz * 0.86),
      new THREE.Vector3(rx * 0.56, 0.08, rz * 0.56),
      new THREE.Vector3(Math.cos(ang) * 1.15, 0.14, Math.sin(ang) * 1.15),
    ]);
    scene.add(new THREE.Mesh(new THREE.TubeGeometry(curve, 20, 0.038, 10, false), chassisMat));
    const bead = new THREE.Mesh(new THREE.SphereGeometry(0.055, 10, 10), idx % 2 === 0 ? glowBlue : glowEmerald);
    scene.add(bead);
    fiberBeads.push({ bead, curve, offset: idx * 0.25, speed: 0.011 + idx * 0.002 });
  });

  // Central Stepped Cyber-Vault Dais
  const dais1 = new THREE.Mesh(new THREE.CylinderGeometry(2.05, 2.32, 0.12, 6), chassisMat);
  dais1.position.y = 0.06; dais1.receiveShadow = true; dais1.castShadow = true; scene.add(dais1);
  const daisRing = new THREE.Mesh(new THREE.TorusGeometry(2.06, 0.032, 12, 6), glowCobalt);
  daisRing.rotation.x = Math.PI / 2; daisRing.position.y = 0.13; scene.add(daisRing);

  // --- Sculpted Hero: OSFW Optical Inspection Core + Twin Titanium Turbine Rings ---
  const vault = new THREE.Group();
  vault.position.y = 1.9;
  scene.add(vault);

  const ringA = new THREE.Mesh(new THREE.TorusGeometry(1.18, 0.085, 18, 6), chassisMat);
  ringA.castShadow = true; vault.add(ringA);
  vault.add(new THREE.Mesh(new THREE.TorusGeometry(1.18, 0.022, 10, 6), glowBlue));

  const ringB = new THREE.Mesh(new THREE.TorusGeometry(1.48, 0.055, 16, 72), chassisMat);
  ringB.rotation.x = Math.PI / 3; vault.add(ringB);
  const ringBGlow = new THREE.Mesh(new THREE.TorusGeometry(1.48, 0.018, 10, 72), glowEmerald);
  ringBGlow.rotation.x = Math.PI / 3; vault.add(ringBGlow);

  // Inner Glowing Firewall Crystal
  const coreMat = new THREE.MeshPhysicalMaterial({
    color: 0x38bdf8, emissive: 0x0284c7, emissiveIntensity: 1.9,
    metalness: 0.2, roughness: 0.06, clearcoat: 1.0, transparent: true, opacity: 0.94,
  });
  const core = new THREE.Mesh(new THREE.OctahedronGeometry(0.62, 0), coreMat);
  vault.add(core);

  // Custom GLSL Hex-Lattice Fresnel Energy Barrier
  const barrierMat = makeBarrierShader();
  const barrier = new THREE.Mesh(new THREE.SphereGeometry(2.08, 64, 48), barrierMat);
  vault.add(barrier);

  // 320-Particle Deflection Spark System
  const SPARKS = 320;
  const sPos = new Float32Array(SPARKS * 3);
  const sVel = [];
  const sLife = new Float32Array(SPARKS);
  for (let i = 0; i < SPARKS; i++) {
    sPos[i * 3 + 1] = -50;
    sVel.push(new THREE.Vector3());
    sLife[i] = 0;
  }
  const sGeo = new THREE.BufferGeometry();
  sGeo.setAttribute('position', new THREE.BufferAttribute(sPos, 3));
  const sMat = new THREE.PointsMaterial({
    color: 0xfb7185, size: 0.14, transparent: true, opacity: 0.95,
    blending: THREE.AdditiveBlending, depthWrite: false,
  });
  scene.add(new THREE.Points(sGeo, sMat));
  let sCursor = 0;
  const vaultCenter = new THREE.Vector3(0, 1.9, 0);

  function burst(pos, n) {
    for (let k = 0; k < n; k++) {
      const i = sCursor; sCursor = (sCursor + 1) % SPARKS;
      sPos[i * 3] = pos.x; sPos[i * 3 + 1] = pos.y; sPos[i * 3 + 2] = pos.z;
      const d = pos.clone().sub(vaultCenter).normalize();
      sVel[i].set(
        d.x * (0.06 + Math.random() * 0.09) + (Math.random() - 0.5) * 0.08,
        d.y * (0.06 + Math.random() * 0.09) + Math.random() * 0.06,
        d.z * (0.06 + Math.random() * 0.09) + (Math.random() - 0.5) * 0.08
      );
      sLife[i] = 1.0;
    }
  }

  // Ballistic Attack / Legitimate Packet Stream
  const pktGeo = new THREE.SphereGeometry(0.08, 10, 10);
  const hostileMat = new THREE.MeshStandardMaterial({ color: 0xf43f5e, emissive: 0xe11d48, emissiveIntensity: 2.6 });
  const benignMat = new THREE.MeshStandardMaterial({ color: 0x38bdf8, emissive: 0x0ea5e9, emissiveIntensity: 2.3 });
  const dockerMat = new THREE.MeshStandardMaterial({ color: 0x34d399, emissive: 0x059669, emissiveIntensity: 2.3 });
  const packets = [];

  let fmode = 'normal', paused = false, inView = true, tick = 0, hitTime = 10, raf = 0;
  const tmp = new THREE.Vector3();

  function spawnPacket() {
    const th = Math.random() * Math.PI * 2;
    const ph = (Math.random() - 0.1) * Math.PI * 0.48;
    const dist = 6.0 + Math.random() * 1.4;
    const hostile = Math.random() < (fmode === 'ddos' ? 0.82 : (fmode === 'docker' ? 0.14 : 0.46));
    const mesh = new THREE.Mesh(pktGeo, hostile ? hostileMat : (fmode === 'docker' ? dockerMat : benignMat));
    const start = new THREE.Vector3(Math.cos(ph) * Math.cos(th) * dist, 2.0 + Math.sin(ph) * dist * 0.5, Math.cos(ph) * Math.sin(th) * dist);
    if (start.y < 0.7) start.y = 0.7 + Math.random() * 1.2;
    mesh.position.copy(start); scene.add(mesh);
    const mid = start.clone().lerp(vaultCenter, 0.5); mid.y += (Math.random() - 0.2) * 1.2;
    packets.push({
      mesh, curve: new THREE.QuadraticBezierCurve3(start, mid, vaultCenter),
      t: 0, speed: (fmode === 'ddos' ? 0.025 : 0.015) + Math.random() * 0.008,
      hostile, deflected: false, vel: new THREE.Vector3(), life: 1,
    });
  }

  applyResponsiveCamera(true);
  const resizeHandler = () => applyResponsiveCamera(false);
  window.addEventListener('resize', resizeHandler);
  const io = new IntersectionObserver((e) => { inView = e.some((x) => x.isIntersecting); }, { threshold: 0.05 });
  io.observe(stage);

  const modeBtns = document.querySelectorAll('[data-fmode]');
  modeBtns.forEach((btn) => {
    btn.onclick = () => {
      fmode = btn.dataset.fmode;
      modeBtns.forEach((b) => b.classList.toggle('active', b === btn));
      const col = fmode === 'ddos' ? 0xf43f5e : (fmode === 'docker' ? 0x10b981 : 0x38bdf8);
      barrierMat.uniforms.uColor.value.setHex(col);
      coreGlow.color.setHex(col);
      bloomPass.strength = fmode === 'ddos' ? 0.68 : 0.55;
    };
  });
  const camBtns = document.querySelectorAll('[data-fcam]');
  camBtns.forEach((btn) => {
    btn.onclick = () => {
      camPreset = btn.dataset.fcam;
      camBtns.forEach((b) => b.classList.toggle('active', b === btn));
      applyResponsiveCamera(false);
    };
  });
  const pauseBtn = document.getElementById('fPauseBtn');
  if (pauseBtn) {
    pauseBtn.onclick = () => {
      paused = !paused;
      pauseBtn.textContent = paused ? (document.documentElement.lang === 'tr' ? 'Devam Et' : 'Resume') : (document.documentElement.lang === 'tr' ? 'Duraklat' : 'Pause');
      pauseBtn.classList.toggle('active', paused);
    };
  }
  controls.addEventListener('start', () => { lerpCamera = false; });

  function animate() {
    raf = requestAnimationFrame(animate);
    if (!inView) return;
    if (lerpCamera) {
      camera.position.lerp(desiredCamPos, 0.08);
      if (camera.position.distanceTo(desiredCamPos) < 0.05) lerpCamera = false;
    }
    controls.update();

    if (!paused) {
      tick++;
      const t = tick * 0.016;
      hitTime += 0.032;
      barrierMat.uniforms.uTime.value = t;
      barrierMat.uniforms.uHitTime.value = hitTime;
      vault.position.y = 1.9 + Math.sin(t * 1.15) * 0.08;
      ringA.rotation.z += 0.008;
      ringA.rotation.x = 0.25 + Math.sin(t * 0.6) * 0.18;
      ringB.rotation.y -= 0.007;
      ringBGlow.rotation.y -= 0.007;
      core.rotation.y += 0.016;
      core.rotation.x = Math.sin(t * 0.9) * 0.3;
      coreMat.emissiveIntensity = 1.7 + Math.sin(t * 2.8) * 0.35 + (fmode === 'ddos' ? 0.5 : 0);

      fiberBeads.forEach((fb) => {
        fb.offset = (fb.offset + (fmode === 'docker' ? fb.speed * 1.9 : fb.speed)) % 1;
        fb.curve.getPoint(fb.offset, fb.bead.position);
      });

      const sp = sGeo.attributes.position.array;
      for (let i = 0; i < SPARKS; i++) {
        if (sLife[i] > 0) {
          sp[i * 3] += sVel[i].x; sp[i * 3 + 1] += sVel[i].y; sp[i * 3 + 2] += sVel[i].z;
          sVel[i].y -= 0.004; sLife[i] -= 0.038;
          if (sLife[i] <= 0) sp[i * 3 + 1] = -50;
        }
      }
      sGeo.attributes.position.needsUpdate = true;

      if (Math.random() < (fmode === 'ddos' ? 0.6 : (fmode === 'docker' ? 0.25 : 0.2)) && packets.length < 44) spawnPacket();

      for (let i = packets.length - 1; i >= 0; i--) {
        const p = packets[i];
        if (!p.deflected) {
          p.t += p.speed;
          if (p.t >= 1) { scene.remove(p.mesh); packets.splice(i, 1); continue; }
          p.curve.getPoint(p.t, tmp);
          p.mesh.position.copy(tmp);
          const d = tmp.distanceTo(vaultCenter);
          if (p.hostile && d <= 2.15) {
            p.deflected = true;
            p.vel.copy(tmp).sub(vaultCenter).normalize().multiplyScalar(0.11);
            p.vel.y += 0.04;
            burst(tmp, fmode === 'ddos' ? 18 : 10);
            barrierMat.uniforms.uHitPos.value.copy(tmp).sub(vault.position);
            hitTime = 0;
          } else if (!p.hostile && d <= 0.72) {
            scene.remove(p.mesh); packets.splice(i, 1);
          }
        } else {
          p.mesh.position.add(p.vel);
          p.vel.y -= 0.003; p.life -= 0.042;
          p.mesh.scale.setScalar(Math.max(0.01, p.life));
          if (p.life <= 0) { scene.remove(p.mesh); packets.splice(i, 1); }
        }
      }

      if (tick % 24 === 0) {
        const hb = document.getElementById('hudBlk'), ha = document.getElementById('hudAll');
        if (hb) hb.textContent = String(fmode === 'ddos' ? 1480 + Math.floor(Math.random() * 240) : (fmode === 'docker' ? 6 + Math.floor(Math.random() * 5) : 14 + Math.floor(Math.random() * 9)));
        if (ha) ha.textContent = String(fmode === 'docker' ? 620 + Math.floor(Math.random() * 80) : (fmode === 'ddos' ? 110 + Math.floor(Math.random() * 30) : 135 + Math.floor(Math.random() * 25)));
      }
    }

    composer.render();
  }
  animate();

  activeCleanup = () => {
    cancelAnimationFrame(raf);
    io.disconnect();
    window.removeEventListener('resize', resizeHandler);
    controls.dispose();
    envTex.dispose();
    pmrem.dispose();
    packets.forEach((p) => scene.remove(p.mesh));
    composer.dispose();
    renderer.dispose();
  };
}
