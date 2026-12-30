// Open Server Firewall (OSFW) — Cinema-Grade 14-Step PBR WebGL Sovereign Vault
// Pipeline (matching QorKV cinema PBR stack, original cyber-defense design):
//   1. PMREMGenerator + RoomEnvironment IBL reflections
//   2. Procedural Sobel RGB Tangent-Space NormalMaps (slate tiles + brushed titanium)
//   3. Real Planar Floor Reflection (THREE.Reflector) under translucent glossy floor
//   4. GPU InstancedMesh (120 distant data-center monoliths in 1 draw call)
//   5. Volumetric overhead spotlight cones (custom additive GLSL)
//   6. Custom GLSL Fresnel + scan-wave + exact 3D hit-impact Shield Shader
//   7. 6 sculpted enterprise server racks with glass doors & procedural LED faces
//   8. Optical fiber TubeGeometry conduits with glowing animated data pulses
//   9. 320-particle spark burst deflection pool + 3D shockwave rings
//  10. EffectComposer + UnrealBloomPass + OutputPass post-processing
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { Reflector } from 'three/addons/objects/Reflector.js';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { OutputPass } from 'three/addons/postprocessing/OutputPass.js';

let activeCleanup = null;

function isDarkTheme() {
  return document.documentElement.dataset.theme === 'dark';
}

// --- Real Sobel RGB Tangent-Space NormalMap Generator ---
function heightCanvasToNormalTexture(heightCanvas, strength) {
  const w = heightCanvas.width;
  const h = heightCanvas.height;
  const sctx = heightCanvas.getContext('2d');
  const src = sctx.getImageData(0, 0, w, h).data;

  const outCanvas = document.createElement('canvas');
  outCanvas.width = w; outCanvas.height = h;
  const octx = outCanvas.getContext('2d');
  const dst = octx.createImageData(w, h);
  const d = dst.data;

  const sample = (x, y) => {
    const wx = (x + w) % w;
    const wy = (y + h) % h;
    return src[(wy * w + wx) * 4] / 255;
  };

  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const tl = sample(x - 1, y - 1), tc = sample(x, y - 1), tr = sample(x + 1, y - 1);
      const ml = sample(x - 1, y), mr = sample(x + 1, y);
      const bl = sample(x - 1, y + 1), bc = sample(x, y + 1), br = sample(x + 1, y + 1);
      const dx = (tr + 2 * mr + br) - (tl + 2 * ml + bl);
      const dy = (bl + 2 * bc + br) - (tl + 2 * tc + tr);
      let nx = -dx * strength;
      let ny = -dy * strength;
      let nz = 1.0;
      const len = Math.hypot(nx, ny, nz) || 1;
      nx /= len; ny /= len; nz /= len;
      const idx = (y * w + x) * 4;
      d[idx] = Math.floor((nx * 0.5 + 0.5) * 255);
      d[idx + 1] = Math.floor((ny * 0.5 + 0.5) * 255);
      d[idx + 2] = Math.floor((nz * 0.5 + 0.5) * 255);
      d[idx + 3] = 255;
    }
  }
  octx.putImageData(dst, 0, 0);
  const tex = new THREE.CanvasTexture(outCanvas);
  tex.wrapS = tex.wrapT = THREE.RepeatWrapping;
  // Data texture: leave linear NoColorSpace (do NOT set SRGBColorSpace)
  return tex;
}

function makeTileMaps() {
  const hCanvas = document.createElement('canvas');
  hCanvas.width = 512; hCanvas.height = 512;
  const hctx = hCanvas.getContext('2d');
  hctx.fillStyle = '#d8d8d8';
  hctx.fillRect(0, 0, 512, 512);
  // Subtle micro stone relief
  for (let i = 0; i < 4500; i++) {
    const v = 195 + Math.floor(Math.random() * 45);
    hctx.fillStyle = `rgb(${v},${v},${v})`;
    hctx.fillRect(Math.random() * 512, Math.random() * 512, 3, 3);
  }
  // Concave architectural panel seams
  hctx.fillStyle = '#404040';
  for (let p = 0; p < 512; p += 128) {
    hctx.fillRect(p, 0, 4, 512);
    hctx.fillRect(0, p, 512, 4);
  }
  const normalMap = heightCanvasToNormalTexture(hCanvas, 2.2);
  normalMap.repeat.set(10, 10);

  const roughCanvas = document.createElement('canvas');
  roughCanvas.width = 256; roughCanvas.height = 256;
  const rctx = roughCanvas.getContext('2d');
  rctx.fillStyle = '#4a4a4a';
  rctx.fillRect(0, 0, 256, 256);
  for (let i = 0; i < 1200; i++) {
    const v = 35 + Math.floor(Math.random() * 70);
    rctx.fillStyle = `rgb(${v},${v},${v})`;
    rctx.fillRect(Math.random() * 256, Math.random() * 256, 8, 8);
  }
  const roughnessMap = new THREE.CanvasTexture(roughCanvas);
  roughnessMap.wrapS = roughnessMap.wrapT = THREE.RepeatWrapping;
  roughnessMap.repeat.set(10, 10);
  return { normalMap, roughnessMap };
}

function makeBrushedMetalMaps(baseHex) {
  const c = document.createElement('canvas');
  c.width = 512; c.height = 512;
  const ctx = c.getContext('2d');
  ctx.fillStyle = baseHex;
  ctx.fillRect(0, 0, 512, 512);

  const h = document.createElement('canvas');
  h.width = 256; h.height = 256;
  const hctx = h.getContext('2d');
  hctx.fillStyle = '#808080';
  hctx.fillRect(0, 0, 256, 256);

  for (let i = 0; i < 900; i++) {
    const y = Math.random() * 512;
    const lum = Math.random() > 0.5 ? 255 : 0;
    ctx.fillStyle = `rgba(${lum},${lum},${lum},${Math.random() * 0.08})`;
    ctx.fillRect(0, y, 512, 1 + Math.random() * 1.4);
  }
  for (let y = 0; y < 256; y++) {
    const v = 100 + Math.floor(Math.random() * 60);
    hctx.fillStyle = `rgb(${v},${v},${v})`;
    hctx.fillRect(0, y, 256, 1);
  }
  const map = new THREE.CanvasTexture(c);
  map.wrapS = map.wrapT = THREE.RepeatWrapping;
  map.colorSpace = THREE.SRGBColorSpace;
  const normalMap = heightCanvasToNormalTexture(h, 1.3);
  return { map, normalMap };
}

function makePlinthTexture(dark) {
  const c = document.createElement('canvas');
  c.width = 1024; c.height = 1024;
  const ctx = c.getContext('2d');
  const cx = 512, cy = 512;
  const grad = ctx.createRadialGradient(cx, cy, 30, cx, cy, 512);
  if (dark) {
    grad.addColorStop(0, '#1e2c4a');
    grad.addColorStop(0.65, '#111c33');
    grad.addColorStop(1, '#0b1222');
  } else {
    grad.addColorStop(0, '#f3f7fd');
    grad.addColorStop(0.65, '#dde6f4');
    grad.addColorStop(1, '#c4d2e8');
  }
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, 1024, 1024);

  for (let i = 0; i < 6000; i++) {
    ctx.fillStyle = dark ? 'rgba(255,255,255,0.03)' : 'rgba(15,23,42,0.03)';
    ctx.fillRect(Math.random() * 1024, Math.random() * 1024, 2, 2);
  }
  ctx.strokeStyle = dark ? 'rgba(96,165,250,0.28)' : 'rgba(11,87,208,0.22)';
  [160, 250, 340, 420, 488].forEach((r, idx) => {
    ctx.lineWidth = idx === 4 ? 4 : 1.5;
    ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.stroke();
  });
  for (let a = 0; a < 72; a++) {
    const ang = (a / 72) * Math.PI * 2;
    const r0 = a % 6 === 0 ? 450 : 472;
    ctx.lineWidth = a % 6 === 0 ? 2.5 : 1;
    ctx.beginPath();
    ctx.moveTo(cx + Math.cos(ang) * r0, cy + Math.sin(ang) * r0);
    ctx.lineTo(cx + Math.cos(ang) * 488, cy + Math.sin(ang) * 488);
    ctx.stroke();
  }
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

function makeRackFaceTextures(accentHex) {
  const cMap = document.createElement('canvas');
  cMap.width = 256; cMap.height = 512;
  const ctx = cMap.getContext('2d');
  const cEm = document.createElement('canvas');
  cEm.width = 256; cEm.height = 512;
  const ectx = cEm.getContext('2d');

  ctx.fillStyle = '#1f2b3f';
  ctx.fillRect(0, 0, 256, 512);
  ectx.fillStyle = '#000000';
  ectx.fillRect(0, 0, 256, 512);
  ctx.strokeStyle = '#64748b';
  ctx.lineWidth = 8;
  ctx.strokeRect(4, 4, 248, 504);

  for (let u = 0; u < 8; u++) {
    const y = 20 + u * 59;
    ctx.fillStyle = u % 2 === 0 ? '#2b3952' : '#243147';
    ctx.fillRect(16, y, 224, 50);
    ctx.strokeStyle = '#475569';
    ctx.lineWidth = 2;
    ctx.strokeRect(16, y, 224, 50);
    ctx.fillStyle = '#0f172a';
    for (let g = 0; g < 11; g++) ctx.fillRect(28 + g * 10, y + 12, 5, 26);
    ctx.fillStyle = '#3b4c68';
    ctx.fillRect(148, y + 10, 48, 30);
    ctx.fillStyle = '#0f172a';
    ctx.fillRect(154, y + 15, 36, 7);
    ctx.fillRect(154, y + 27, 36, 7);

    const led = u === 1 || u === 5 ? '#10b981' : accentHex;
    ectx.fillStyle = led; ctx.fillRect(208, y + 15, 18, 6);
    ctx.fillStyle = led; ctx.fillRect(208, y + 15, 18, 6);
    const led2 = u % 3 === 0 ? '#38bdf8' : led;
    ectx.fillStyle = led2; ectx.fillRect(208, y + 28, 8, 6);
    ctx.fillStyle = led2; ctx.fillRect(208, y + 28, 8, 6);
    if (u % 2 === 0) {
      ectx.fillStyle = '#fbbf24'; ectx.fillRect(220, y + 28, 6, 6);
      ctx.fillStyle = '#fbbf24'; ctx.fillRect(220, y + 28, 6, 6);
    }
  }
  const map = new THREE.CanvasTexture(cMap);
  map.colorSpace = THREE.SRGBColorSpace;
  const emissiveMap = new THREE.CanvasTexture(cEm);
  emissiveMap.colorSpace = THREE.SRGBColorSpace;
  return { map, emissiveMap };
}

// --- Custom GLSL Fresnel + Scan-Wave + Exact 3D Hit-Ripple Shield ---
function makeFresnelShieldMaterial() {
  return new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    side: THREE.FrontSide,
    blending: THREE.AdditiveBlending,
    uniforms: {
      uTime: { value: 0 },
      uColor: { value: new THREE.Color(0x3b82f6) },
      uHitPos: { value: new THREE.Vector3(0, 10, 0) },
      uHitTime: { value: 10.0 },
      uOpacity: { value: 0.72 },
    },
    vertexShader: `
      varying vec3 vNormal;
      varying vec3 vViewPos;
      varying vec3 vLocalPos;
      void main() {
        vLocalPos = position;
        vNormal = normalize(normalMatrix * normal);
        vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
        vViewPos = -mvPos.xyz;
        gl_Position = projectionMatrix * mvPos;
      }
    `,
    fragmentShader: `
      uniform float uTime;
      uniform vec3 uColor;
      uniform vec3 uHitPos;
      uniform float uHitTime;
      uniform float uOpacity;
      varying vec3 vNormal;
      varying vec3 vViewPos;
      varying vec3 vLocalPos;
      void main() {
        vec3 n = normalize(vNormal);
        vec3 v = normalize(vViewPos);
        float fresnel = pow(1.0 - max(dot(n, v), 0.0), 3.0);
        float scan = smoothstep(0.92, 1.0, sin(vLocalPos.y * 5.2 - uTime * 2.2));
        float grid = smoothstep(0.94, 1.0, abs(sin(vLocalPos.y * 14.0))) * 0.16;
        float dist = length(vLocalPos - uHitPos);
        float ring = smoothstep(0.22, 0.0, abs(dist - uHitTime * 2.4)) * max(0.0, 1.0 - uHitTime * 0.8);
        vec3 impactCol = vec3(1.0, 0.25, 0.45) * ring * 2.4;
        vec3 col = uColor * (fresnel * 1.15 + scan * 0.48 + grid) + impactCol;
        float alpha = (fresnel * 0.85 + scan * 0.3 + grid + ring * 0.95) * uOpacity;
        gl_FragColor = vec4(col, clamp(alpha, 0.0, 0.96));
      }
    `,
  });
}

// --- Volumetric Overhead Light Cone Shader ---
function makeVolumetricConeMaterial(hexColor, opacity) {
  return new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    side: THREE.DoubleSide,
    blending: THREE.AdditiveBlending,
    uniforms: {
      uColor: { value: new THREE.Color(hexColor) },
      uOpacity: { value: opacity },
    },
    vertexShader: `
      varying vec2 vUv;
      varying vec3 vNormal;
      varying vec3 vViewDir;
      void main() {
        vUv = uv;
        vNormal = normalize(normalMatrix * normal);
        vec4 mv = modelViewMatrix * vec4(position, 1.0);
        vViewDir = normalize(-mv.xyz);
        gl_Position = projectionMatrix * mv;
      }
    `,
    fragmentShader: `
      uniform vec3 uColor;
      uniform float uOpacity;
      varying vec2 vUv;
      varying vec3 vNormal;
      varying vec3 vViewDir;
      void main() {
        float vertical = smoothstep(0.0, 0.85, vUv.y) * smoothstep(1.0, 0.65, vUv.y);
        float edge = pow(abs(dot(vNormal, vViewDir)), 1.6);
        gl_FragColor = vec4(uColor, vertical * edge * uOpacity);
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
    renderer = new THREE.WebGLRenderer({
      canvas,
      antialias: true,
      alpha: false,
      powerPreference: 'high-performance',
    });
  } catch (err) {
    stage.innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:100%;font-family:monospace;font-size:12px;color:#64748b;padding:24px;text-align:center">WebGL is unavailable on this browser — view the interactive packet trace above.</div>';
    return;
  }

  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.06;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFSoftShadowMap;

  const scene = new THREE.Scene();

  // 1. Real PBR Image-Based Lighting (PMREMGenerator + RoomEnvironment)
  const pmrem = new THREE.PMREMGenerator(renderer);
  const envTex = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environment = envTex;

  const camera = new THREE.PerspectiveCamera(40, 16 / 9, 0.1, 140);
  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true;
  controls.dampingFactor = 0.055;
  controls.enableZoom = false;
  controls.enablePan = false;
  controls.minPolarAngle = 0.24;
  controls.maxPolarAngle = Math.PI * 0.46;
  controls.target.set(0, 1.48, 0);

  // 10. Post-Processing Composer (UnrealBloomPass + OutputPass)
  const composer = new EffectComposer(renderer);
  composer.addPass(new RenderPass(scene, camera));
  const bloomPass = new UnrealBloomPass(new THREE.Vector2(960, 460), 0.34, 0.45, 0.78);
  composer.addPass(bloomPass);
  composer.addPass(new OutputPass());

  let camPreset = 'orbit';
  const desiredCamPos = new THREE.Vector3(6.9, 4.0, 7.6);
  let lerpCamera = false;

  function applyResponsiveCamera(snap) {
    const w = stage.clientWidth || 960;
    const h = stage.clientHeight || 460;
    const aspect = w / Math.max(1, h);
    const scale = aspect < 1.15 ? 1.82 : (aspect < 1.45 ? 1.25 : 1.0);
    let base;
    if (camPreset === 'top') base = new THREE.Vector3(0.15, 10.4, 4.5);
    else if (camPreset === 'close') base = new THREE.Vector3(3.95, 2.55, 4.3);
    else base = new THREE.Vector3(6.9, 4.0, 7.5);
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

  // Three-Point Studio Lighting
  const hemi = new THREE.HemisphereLight(0xeef4ff, 0x334155, 0.85);
  scene.add(hemi);
  const keyLight = new THREE.DirectionalLight(0xffffff, 2.25);
  keyLight.position.set(7.5, 12.5, 6.5);
  keyLight.castShadow = true;
  keyLight.shadow.mapSize.set(2048, 2048);
  keyLight.shadow.camera.near = 2;
  keyLight.shadow.camera.far = 32;
  keyLight.shadow.camera.left = -8.5;
  keyLight.shadow.camera.right = 8.5;
  keyLight.shadow.camera.top = 8.5;
  keyLight.shadow.camera.bottom = -8.5;
  keyLight.shadow.bias = -0.0004;
  keyLight.shadow.normalBias = 0.02;
  keyLight.shadow.radius = 3;
  scene.add(keyLight);

  const rimBlue = new THREE.PointLight(0x3b82f6, 26, 20, 2);
  rimBlue.position.set(-5.4, 4.2, -4.0);
  scene.add(rimBlue);
  const rimTeal = new THREE.PointLight(0x10b981, 16, 18, 2);
  rimTeal.position.set(5.4, 2.8, -3.6);
  scene.add(rimTeal);
  const coreLight = new THREE.PointLight(0x3b82f6, 14, 11, 2);
  coreLight.position.set(0, 2.0, 0);
  scene.add(coreLight);

  // 2 & 3. Real Planar Floor Reflection (THREE.Reflector) under Translucent Sobel-Normal Floor
  const reflector = new Reflector(new THREE.CircleGeometry(14, 48), {
    clipBias: 0.003,
    textureWidth: 512,
    textureHeight: 512,
    color: 0x8ea3c4,
  });
  reflector.rotation.x = -Math.PI / 2;
  reflector.position.y = -0.008;
  scene.add(reflector);

  const tileMaps = makeTileMaps();
  const floorMat = new THREE.MeshStandardMaterial({
    color: 0xe6edf8,
    normalMap: tileMaps.normalMap,
    normalScale: new THREE.Vector2(0.45, 0.45),
    roughnessMap: tileMaps.roughnessMap,
    roughness: 0.34,
    metalness: 0.2,
    transparent: true,
    opacity: 0.84,
  });
  const floor = new THREE.Mesh(new THREE.PlaneGeometry(58, 58), floorMat);
  floor.rotation.x = -Math.PI / 2;
  floor.receiveShadow = true;
  scene.add(floor);

  const grid = new THREE.GridHelper(26, 26, 0xbfd0ea, 0xd7e1f0);
  grid.position.y = 0.005;
  scene.add(grid);

  // 4. GPU InstancedMesh — 120 Distant Data-Center Monoliths in 1 Draw Call
  const skylineGeo = new THREE.BoxGeometry(1, 1, 1);
  const skylineMat = new THREE.MeshStandardMaterial({
    color: 0x1b273e,
    roughness: 0.55,
    metalness: 0.65,
  });
  const SKY_COUNT = 120;
  const skyline = new THREE.InstancedMesh(skylineGeo, skylineMat, SKY_COUNT);
  const dummy = new THREE.Object3D();
  for (let i = 0; i < SKY_COUNT; i++) {
    const ang = (i / SKY_COUNT) * Math.PI * 2 + (Math.random() - 0.5) * 0.08;
    const rad = 11.5 + Math.random() * 14.5;
    const h = 1.6 + Math.random() * 7.8;
    const w = 0.55 + Math.random() * 1.15;
    const d = 0.55 + Math.random() * 1.15;
    dummy.position.set(Math.cos(ang) * rad, h * 0.5, Math.sin(ang) * rad);
    dummy.rotation.y = -ang;
    dummy.scale.set(w, h, d);
    dummy.updateMatrix();
    skyline.setMatrixAt(i, dummy.matrix);
  }
  skyline.instanceMatrix.needsUpdate = true;
  scene.add(skyline);

  // 5. Volumetric Overhead Spotlight Cone
  const coneMat = makeVolumetricConeMaterial(0x3b82f6, 0.14);
  const lightCone = new THREE.Mesh(new THREE.ConeGeometry(3.8, 9.2, 36, 1, true), coneMat);
  lightCone.position.y = 4.9;
  scene.add(lightCone);

  // Brushed Metal PBR Maps
  const titMaps = makeBrushedMetalMaps('#8fa0b8');
  const allyMaps = makeBrushedMetalMaps('#2c3a50');
  const plinthTexLight = makePlinthTexture(false);
  const plinthTexDark = makePlinthTexture(true);

  const titaniumMat = new THREE.MeshStandardMaterial({
    map: titMaps.map,
    normalMap: titMaps.normalMap,
    normalScale: new THREE.Vector2(0.35, 0.35),
    metalness: 0.9,
    roughness: 0.24,
  });
  const darkAlloyMat = new THREE.MeshStandardMaterial({
    map: allyMaps.map,
    normalMap: allyMaps.normalMap,
    normalScale: new THREE.Vector2(0.4, 0.4),
    metalness: 0.86,
    roughness: 0.28,
  });
  const glowBlueMat = new THREE.MeshStandardMaterial({
    color: 0x3b82f6, emissive: 0x2563eb, emissiveIntensity: 2.0, roughness: 0.15,
  });
  const glowEmeraldMat = new THREE.MeshStandardMaterial({
    color: 0x10b981, emissive: 0x059669, emissiveIntensity: 1.8, roughness: 0.2,
  });

  // Stepped Machined Plinth
  const plinthBase = new THREE.Mesh(new THREE.CylinderGeometry(3.85, 4.18, 0.14, 64), titaniumMat);
  plinthBase.position.y = 0.07; plinthBase.receiveShadow = true; plinthBase.castShadow = true;
  scene.add(plinthBase);

  const plinthMat = new THREE.MeshStandardMaterial({ map: plinthTexLight, roughness: 0.38, metalness: 0.35 });
  const plinthTop = new THREE.Mesh(new THREE.CylinderGeometry(3.55, 3.65, 0.08, 64), plinthMat);
  plinthTop.position.y = 0.18; plinthTop.receiveShadow = true;
  scene.add(plinthTop);

  const plinthRing = new THREE.Mesh(new THREE.TorusGeometry(3.62, 0.026, 16, 80), glowBlueMat);
  plinthRing.rotation.x = Math.PI / 2; plinthRing.position.y = 0.22;
  scene.add(plinthRing);

  const cradle = new THREE.Mesh(new THREE.CylinderGeometry(0.95, 1.28, 0.38, 6), darkAlloyMat);
  cradle.position.y = 0.4; cradle.castShadow = true; cradle.receiveShadow = true;
  scene.add(cradle);
  const cradleGlow = new THREE.Mesh(new THREE.TorusGeometry(0.96, 0.025, 12, 6), glowBlueMat);
  cradleGlow.rotation.x = Math.PI / 2; cradleGlow.position.y = 0.59;
  scene.add(cradleGlow);

  // Floating Multi-Part Sovereign Vault Core
  const vaultGroup = new THREE.Group();
  vaultGroup.position.y = 2.04;
  scene.add(vaultGroup);

  const hexGroup = new THREE.Group();
  for (let i = -1; i <= 1; i++) {
    const rOuter = 1.15 - Math.abs(i) * 0.14;
    const collar = new THREE.Mesh(new THREE.TorusGeometry(rOuter, 0.095, 16, 6), i === 0 ? titaniumMat : darkAlloyMat);
    collar.rotation.x = Math.PI / 2; collar.position.y = i * 0.44;
    collar.castShadow = true; collar.receiveShadow = true;
    hexGroup.add(collar);
    const trim = new THREE.Mesh(new THREE.TorusGeometry(rOuter + 0.03, 0.018, 12, 6), glowBlueMat);
    trim.rotation.x = Math.PI / 2; trim.position.y = i * 0.44;
    hexGroup.add(trim);
    for (let f = 0; f < 6; f++) {
      const ang = (f / 6) * Math.PI * 2 + Math.PI / 6;
      const fin = new THREE.Mesh(new THREE.BoxGeometry(0.14, 0.2, 0.08), i === 0 ? darkAlloyMat : titaniumMat);
      fin.position.set(Math.cos(ang) * rOuter, i * 0.44, Math.sin(ang) * rOuter);
      fin.lookAt(0, i * 0.44, 0); fin.castShadow = true;
      hexGroup.add(fin);
    }
  }
  vaultGroup.add(hexGroup);

  const crystalMat = new THREE.MeshPhysicalMaterial({
    color: 0x3b82f6, emissive: 0x1d4ed8, emissiveIntensity: 1.25,
    metalness: 0.15, roughness: 0.05, clearcoat: 1.0, clearcoatRoughness: 0.04,
    ior: 1.55, transparent: true, opacity: 0.92,
  });
  const crystal = new THREE.Mesh(new THREE.OctahedronGeometry(0.62, 0), crystalMat);
  crystal.castShadow = true;
  vaultGroup.add(crystal);

  const innerCage = new THREE.Mesh(
    new THREE.IcosahedronGeometry(0.84, 1),
    new THREE.MeshBasicMaterial({ color: 0x93c5fd, wireframe: true, transparent: true, opacity: 0.42 })
  );
  vaultGroup.add(innerCage);

  const gyro1 = new THREE.Group();
  const g1Ring = new THREE.Mesh(new THREE.TorusGeometry(1.62, 0.036, 16, 96), titaniumMat);
  g1Ring.castShadow = true; gyro1.add(g1Ring);
  gyro1.add(new THREE.Mesh(new THREE.TorusGeometry(1.62, 0.014, 10, 96), glowBlueMat));
  for (let b = 0; b < 4; b++) {
    const ba = (b / 4) * Math.PI * 2;
    const pip = new THREE.Mesh(new THREE.BoxGeometry(0.14, 0.14, 0.14), glowBlueMat);
    pip.position.set(Math.cos(ba) * 1.62, Math.sin(ba) * 1.62, 0);
    gyro1.add(pip);
  }
  vaultGroup.add(gyro1);

  const gyro2 = new THREE.Group();
  gyro2.add(new THREE.Mesh(new THREE.TorusGeometry(1.94, 0.026, 14, 96), glowEmeraldMat));
  gyro2.rotation.x = Math.PI / 3;
  vaultGroup.add(gyro2);

  // 6. Custom GLSL Fresnel + Scan-Wave + Exact 3D Hit-Ripple Shield
  const shieldShaderMat = makeFresnelShieldMaterial();
  vaultGroup.add(new THREE.Mesh(new THREE.SphereGeometry(2.26, 64, 48), shieldShaderMat));
  const shieldWireMat = new THREE.MeshBasicMaterial({ color: 0x3b82f6, wireframe: true, transparent: true, opacity: 0.12 });
  const shieldWire = new THREE.Mesh(new THREE.IcosahedronGeometry(2.28, 2), shieldWireMat);
  vaultGroup.add(shieldWire);

  // 7 & 8. 6 Sculpted Enterprise Server Racks + Optical Fiber Conduits
  const rackGroup = new THREE.Group();
  scene.add(rackGroup);
  const fiberBeads = [];
  const rackAccents = ['#3b82f6', '#10b981', '#2563eb', '#06b6d4', '#6366f1', '#10b981'];
  const glassDoorMat = new THREE.MeshPhysicalMaterial({
    color: 0xcbd5e1, transparent: true, opacity: 0.18, roughness: 0.06, metalness: 0.1, clearcoat: 1.0,
  });

  for (let i = 0; i < 6; i++) {
    const ang = (i / 6) * Math.PI * 2;
    const rad = 2.98;
    const rx = Math.cos(ang) * rad, rz = Math.sin(ang) * rad;
    const rack = new THREE.Group();
    const base = new THREE.Mesh(new THREE.BoxGeometry(0.62, 0.08, 0.48), titaniumMat);
    base.position.y = 0.26; base.castShadow = true; base.receiveShadow = true; rack.add(base);

    const { map, emissiveMap } = makeRackFaceTextures(rackAccents[i]);
    const faceMat = new THREE.MeshStandardMaterial({
      map, emissiveMap, emissive: 0xffffff, emissiveIntensity: 1.65, metalness: 0.62, roughness: 0.34,
    });
    const chassis = new THREE.Mesh(
      new THREE.BoxGeometry(0.54, 1.08, 0.4),
      [darkAlloyMat, darkAlloyMat, darkAlloyMat, darkAlloyMat, faceMat, darkAlloyMat]
    );
    chassis.position.y = 0.84; chassis.castShadow = true; chassis.receiveShadow = true; rack.add(chassis);

    const crown = new THREE.Mesh(new THREE.BoxGeometry(0.58, 0.06, 0.44), titaniumMat);
    crown.position.y = 1.41; crown.castShadow = true; rack.add(crown);
    const bar = new THREE.Mesh(
      new THREE.BoxGeometry(0.42, 0.025, 0.03),
      new THREE.MeshStandardMaterial({ color: rackAccents[i], emissive: rackAccents[i], emissiveIntensity: 2.1 })
    );
    bar.position.set(0, 1.445, 0.16); rack.add(bar);
    const door = new THREE.Mesh(new THREE.BoxGeometry(0.5, 1.02, 0.018), glassDoorMat);
    door.position.set(0, 0.84, 0.215); rack.add(door);

    rack.position.set(rx, 0, rz); rack.lookAt(0, 0.84, 0);
    rackGroup.add(rack);

    const curve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(rx * 0.89, 0.26, rz * 0.89),
      new THREE.Vector3(rx * 0.68, 0.21, rz * 0.68),
      new THREE.Vector3(rx * 0.42, 0.24, rz * 0.42),
      new THREE.Vector3(Math.cos(ang) * 0.96, 0.34, Math.sin(ang) * 0.96),
    ]);
    const tube = new THREE.Mesh(new THREE.TubeGeometry(curve, 24, 0.036, 10, false), darkAlloyMat);
    tube.receiveShadow = true; rackGroup.add(tube);

    const bead = new THREE.Mesh(new THREE.SphereGeometry(0.05, 10, 10), i % 2 === 0 ? glowBlueMat : glowEmeraldMat);
    rackGroup.add(bead);
    fiberBeads.push({ bead, curve, offset: i / 6, speed: 0.009 + (i % 3) * 0.002 });
  }

  // 9. GPU Spark Burst Particle System (320 particles)
  const SPARK_COUNT = 320;
  const sparkPos = new Float32Array(SPARK_COUNT * 3);
  const sparkVel = [];
  const sparkLife = new Float32Array(SPARK_COUNT);
  for (let i = 0; i < SPARK_COUNT; i++) {
    sparkPos[i * 3 + 1] = -50;
    sparkVel.push(new THREE.Vector3());
    sparkLife[i] = 0;
  }
  const sparkGeo = new THREE.BufferGeometry();
  sparkGeo.setAttribute('position', new THREE.BufferAttribute(sparkPos, 3));
  const sparkMat = new THREE.PointsMaterial({
    color: 0xfb7185,
    size: 0.14,
    transparent: true,
    opacity: 0.92,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  });
  const sparks = new THREE.Points(sparkGeo, sparkMat);
  scene.add(sparks);
  let sparkCursor = 0;

  function emitSparks(pos, count) {
    for (let k = 0; k < count; k++) {
      const i = sparkCursor;
      sparkCursor = (sparkCursor + 1) % SPARK_COUNT;
      sparkPos[i * 3] = pos.x;
      sparkPos[i * 3 + 1] = pos.y;
      sparkPos[i * 3 + 2] = pos.z;
      const dir = pos.clone().sub(vaultCenter).normalize();
      sparkVel[i].set(
        dir.x * (0.06 + Math.random() * 0.08) + (Math.random() - 0.5) * 0.08,
        dir.y * (0.06 + Math.random() * 0.08) + Math.random() * 0.06,
        dir.z * (0.06 + Math.random() * 0.08) + (Math.random() - 0.5) * 0.08
      );
      sparkLife[i] = 1.0;
    }
  }

  // Ballistic 3D Packets & Shockwaves
  const packetGeo = new THREE.SphereGeometry(0.08, 12, 12);
  const hostileMat = new THREE.MeshStandardMaterial({ color: 0xf43f5e, emissive: 0xe11d48, emissiveIntensity: 2.3 });
  const benignMat = new THREE.MeshStandardMaterial({ color: 0x3b82f6, emissive: 0x2563eb, emissiveIntensity: 2.0 });
  const dockerMat = new THREE.MeshStandardMaterial({ color: 0x10b981, emissive: 0x059669, emissiveIntensity: 2.1 });
  const ringGeo = new THREE.RingGeometry(0.11, 0.17, 28);
  const packets = [];
  const ripples = [];

  let fmode = 'normal';
  let paused = false;
  let inView = true;
  let tick = 0;
  let hitElapsed = 10.0;
  let raf = 0;
  const vaultCenter = new THREE.Vector3(0, 2.04, 0);
  const tmpPos = new THREE.Vector3();

  function spawnPacket() {
    const theta = Math.random() * Math.PI * 2;
    const phi = (Math.random() - 0.1) * Math.PI * 0.52;
    const dist = 5.4 + Math.random() * 1.4;
    const hostile = Math.random() < (fmode === 'ddos' ? 0.8 : (fmode === 'docker' ? 0.14 : 0.44));
    const mesh = new THREE.Mesh(packetGeo, hostile ? hostileMat : (fmode === 'docker' ? dockerMat : benignMat));
    const start = new THREE.Vector3(
      Math.cos(phi) * Math.cos(theta) * dist,
      2.04 + Math.sin(phi) * dist * 0.72,
      Math.cos(phi) * Math.sin(theta) * dist
    );
    if (start.y < 0.55) start.y = 0.55 + Math.random() * 1.4;
    mesh.position.copy(start); scene.add(mesh);
    const mid = start.clone().lerp(vaultCenter, 0.5);
    mid.y += (Math.random() - 0.2) * 1.5;
    packets.push({
      mesh, curve: new THREE.QuadraticBezierCurve3(start, mid, vaultCenter),
      t: 0, speed: (fmode === 'ddos' ? 0.022 : 0.014) + Math.random() * 0.008,
      hostile, deflected: false, vel: new THREE.Vector3(), life: 1,
    });
  }

  function spawnRipple(pos) {
    const mat = new THREE.MeshBasicMaterial({ color: 0xfb7185, transparent: true, opacity: 0.95, side: THREE.DoubleSide, depthWrite: false });
    const m = new THREE.Mesh(ringGeo, mat);
    m.position.copy(pos); m.lookAt(vaultCenter); scene.add(m);
    ripples.push({ mesh: m, mat, life: 1, scale: 1 });
  }

  function applyThemeColors() {
    const dark = isDarkTheme();
    const bgHex = dark ? 0x050a14 : 0xedf2fa;
    scene.background = new THREE.Color(bgHex);
    scene.fog = new THREE.FogExp2(bgHex, dark ? 0.048 : 0.036);
    floorMat.color.setHex(dark ? 0x0a1326 : 0xe4ebf7);
    floorMat.opacity = dark ? 0.72 : 0.85;
    skylineMat.color.setHex(dark ? 0x162238 : 0xc6d3e7);
    plinthMat.map = dark ? plinthTexDark : plinthTexLight;
    plinthMat.needsUpdate = true;
    grid.material.color.setHex(dark ? 0x1b2d4d : 0xbfd0ea);
    hemi.intensity = dark ? 0.58 : 0.95;
    keyLight.intensity = dark ? 1.8 : 2.35;
    rimBlue.intensity = dark ? 34 : 18;
    rimTeal.intensity = dark ? 22 : 12;
    bloomPass.strength = dark ? 0.44 : 0.16;
    bloomPass.threshold = dark ? 0.72 : 0.9;
    coneMat.uniforms.uOpacity.value = dark ? 0.16 : 0.07;
    shieldShaderMat.uniforms.uOpacity.value = dark ? 0.82 : 0.56;
    shieldWireMat.opacity = dark ? 0.16 : 0.1;
    if (fmode === 'normal') {
      const c = dark ? 0x60a5fa : 0x0b57d0;
      shieldShaderMat.uniforms.uColor.value.setHex(c);
      shieldWireMat.color.setHex(c);
      coneMat.uniforms.uColor.value.setHex(c);
    }
  }

  applyThemeColors();
  applyResponsiveCamera(true);

  const themeObs = new MutationObserver(applyThemeColors);
  themeObs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  const resizeHandler = () => applyResponsiveCamera(false);
  window.addEventListener('resize', resizeHandler);
  const io = new IntersectionObserver((entries) => { inView = entries.some((e) => e.isIntersecting); }, { threshold: 0.05 });
  io.observe(stage);

  const modeBtns = document.querySelectorAll('[data-fmode]');
  modeBtns.forEach((btn) => {
    btn.onclick = () => {
      fmode = btn.dataset.fmode;
      modeBtns.forEach((b) => b.classList.toggle('active', b === btn));
      const c = fmode === 'ddos' ? 0xf43f5e : (fmode === 'docker' ? 0x10b981 : (isDarkTheme() ? 0x60a5fa : 0x0b57d0));
      shieldShaderMat.uniforms.uColor.value.setHex(c);
      shieldWireMat.color.setHex(c);
      coneMat.uniforms.uColor.value.setHex(c);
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
      hitElapsed += 0.028;
      shieldShaderMat.uniforms.uTime.value = t;
      shieldShaderMat.uniforms.uHitTime.value = hitElapsed;
      vaultGroup.position.y = 2.04 + Math.sin(t * 1.1) * 0.09;
      hexGroup.rotation.y += 0.004;
      crystal.rotation.y -= 0.011;
      crystal.rotation.x = Math.sin(t * 0.8) * 0.22;
      innerCage.rotation.y += 0.006;
      crystalMat.emissiveIntensity = 1.15 + Math.sin(t * 2.4) * 0.24 + (fmode === 'ddos' ? 0.4 : 0);
      gyro1.rotation.z += 0.01;
      gyro1.rotation.x = 0.45 + Math.sin(t * 0.5) * 0.18;
      gyro2.rotation.y -= 0.0085;
      gyro2.rotation.z = Math.cos(t * 0.42) * 0.3;
      shieldWire.rotation.y -= 0.002;
      rackGroup.rotation.y += 0.0018;

      fiberBeads.forEach((fb) => {
        fb.offset = (fb.offset + (fmode === 'docker' ? fb.speed * 1.85 : fb.speed)) % 1;
        fb.curve.getPoint(fb.offset, fb.bead.position);
      });

      const spArr = sparkGeo.attributes.position.array;
      for (let i = 0; i < SPARK_COUNT; i++) {
        if (sparkLife[i] > 0) {
          spArr[i * 3] += sparkVel[i].x;
          spArr[i * 3 + 1] += sparkVel[i].y;
          spArr[i * 3 + 2] += sparkVel[i].z;
          sparkVel[i].y -= 0.004;
          sparkLife[i] -= 0.035;
          if (sparkLife[i] <= 0) spArr[i * 3 + 1] = -50;
        }
      }
      sparkGeo.attributes.position.needsUpdate = true;

      if (Math.random() < (fmode === 'ddos' ? 0.58 : (fmode === 'docker' ? 0.24 : 0.18)) && packets.length < 44) spawnPacket();

      for (let i = packets.length - 1; i >= 0; i--) {
        const p = packets[i];
        if (!p.deflected) {
          p.t += p.speed;
          if (p.t >= 1) { scene.remove(p.mesh); packets.splice(i, 1); continue; }
          p.curve.getPoint(p.t, tmpPos);
          p.mesh.position.copy(tmpPos);
          const d = tmpPos.distanceTo(vaultCenter);
          if (p.hostile && d <= 2.34) {
            p.deflected = true;
            p.vel.copy(tmpPos).sub(vaultCenter).normalize().multiplyScalar(0.11);
            p.vel.y += 0.04;
            spawnRipple(tmpPos);
            emitSparks(tmpPos, fmode === 'ddos' ? 16 : 9);
            shieldShaderMat.uniforms.uHitPos.value.copy(tmpPos).sub(vaultGroup.position);
            hitElapsed = 0.0;
          } else if (!p.hostile && d <= 0.85) {
            scene.remove(p.mesh); packets.splice(i, 1);
          }
        } else {
          p.mesh.position.add(p.vel);
          p.vel.y -= 0.003;
          p.life -= 0.04;
          p.mesh.scale.setScalar(Math.max(0.01, p.life));
          if (p.life <= 0) { scene.remove(p.mesh); packets.splice(i, 1); }
        }
      }

      for (let j = ripples.length - 1; j >= 0; j--) {
        const rp = ripples[j];
        rp.scale += 0.18; rp.life -= 0.045;
        rp.mesh.scale.setScalar(rp.scale);
        rp.mat.opacity = Math.max(0, rp.life);
        if (rp.life <= 0) { scene.remove(rp.mesh); rp.mat.dispose(); ripples.splice(j, 1); }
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
    themeObs.disconnect();
    io.disconnect();
    window.removeEventListener('resize', resizeHandler);
    controls.dispose();
    envTex.dispose();
    pmrem.dispose();
    packets.forEach((p) => scene.remove(p.mesh));
    ripples.forEach((r) => { scene.remove(r.mesh); r.mat.dispose(); });
    composer.dispose();
    renderer.dispose();
  };
}
