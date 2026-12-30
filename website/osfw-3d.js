// Open Server Firewall (OSFW) — Photoreal Three.js WebGL PBR Sovereign Vault
// Uses PMREMGenerator + RoomEnvironment IBL, procedural PBR CanvasTextures,
// custom GLSL Fresnel + radar scan-wave + hit-ripple Shield Shader,
// sculpted multi-part server racks with optical-fiber conduits,
// and EffectComposer + UnrealBloomPass + OutputPass post-processing.
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { OutputPass } from 'three/addons/postprocessing/OutputPass.js';

let activeCleanup = null;

function isDarkTheme() {
  return document.documentElement.dataset.theme === 'dark';
}

// --- Procedural PBR Textures (zero external image downloads) ---

function makeBrushedMetalTexture(baseHex, streakAlpha) {
  const c = document.createElement('canvas');
  c.width = 512; c.height = 512;
  const ctx = c.getContext('2d');
  ctx.fillStyle = baseHex;
  ctx.fillRect(0, 0, 512, 512);
  for (let i = 0; i < 900; i++) {
    const y = Math.random() * 512;
    const lum = Math.random() > 0.5 ? 255 : 0;
    ctx.fillStyle = `rgba(${lum},${lum},${lum},${Math.random() * streakAlpha})`;
    ctx.fillRect(0, y, 512, 1 + Math.random() * 1.4);
  }
  const tex = new THREE.CanvasTexture(c);
  tex.wrapS = tex.wrapT = THREE.RepeatWrapping;
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

function makeRoughnessBrushTexture(minV, maxV) {
  const c = document.createElement('canvas');
  c.width = 256; c.height = 256;
  const ctx = c.getContext('2d');
  for (let y = 0; y < 256; y++) {
    const v = Math.floor(minV + Math.random() * (maxV - minV));
    ctx.fillStyle = `rgb(${v},${v},${v})`;
    ctx.fillRect(0, y, 256, 1);
  }
  const tex = new THREE.CanvasTexture(c);
  tex.wrapS = tex.wrapT = THREE.RepeatWrapping;
  return tex;
}

function makePlinthTexture(dark) {
  const c = document.createElement('canvas');
  c.width = 1024; c.height = 1024;
  const ctx = c.getContext('2d');
  const cx = 512, cy = 512;
  const grad = ctx.createRadialGradient(cx, cy, 30, cx, cy, 512);
  if (dark) {
    grad.addColorStop(0, '#18243d');
    grad.addColorStop(0.65, '#101a2e');
    grad.addColorStop(1, '#0b1222');
  } else {
    grad.addColorStop(0, '#eef3fb');
    grad.addColorStop(0.65, '#dde6f3');
    grad.addColorStop(1, '#cbd6e8');
  }
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, 1024, 1024);

  // Micro surface grain
  for (let i = 0; i < 6000; i++) {
    const x = Math.random() * 1024, y = Math.random() * 1024;
    ctx.fillStyle = dark ? 'rgba(255,255,255,0.025)' : 'rgba(15,23,42,0.025)';
    ctx.fillRect(x, y, 2, 2);
  }
  // Machined concentric grooves & radial tick marks
  ctx.strokeStyle = dark ? 'rgba(96,165,250,0.22)' : 'rgba(11,87,208,0.18)';
  [160, 250, 340, 420, 488].forEach((r, idx) => {
    ctx.lineWidth = idx === 4 ? 4 : 1.5;
    ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.stroke();
  });
  for (let a = 0; a < 72; a++) {
    const ang = (a / 72) * Math.PI * 2;
    const r0 = a % 6 === 0 ? 452 : 472;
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

  ctx.fillStyle = '#1d2738';
  ctx.fillRect(0, 0, 256, 512);
  ectx.fillStyle = '#000000';
  ectx.fillRect(0, 0, 256, 512);

  // Outer rack rail frame
  ctx.strokeStyle = '#475569';
  ctx.lineWidth = 8;
  ctx.strokeRect(4, 4, 248, 504);

  // 8 blade units
  for (let u = 0; u < 8; u++) {
    const y = 20 + u * 59;
    ctx.fillStyle = u % 2 === 0 ? '#273449' : '#222e42';
    ctx.fillRect(16, y, 224, 50);
    ctx.strokeStyle = '#3c4d69';
    ctx.lineWidth = 2;
    ctx.strokeRect(16, y, 224, 50);

    // Ventilation louver grille
    ctx.fillStyle = '#0f172a';
    for (let g = 0; g < 11; g++) {
      ctx.fillRect(28 + g * 10, y + 12, 5, 26);
    }

    // Drive bay dividers
    ctx.fillStyle = '#334155';
    ctx.fillRect(148, y + 10, 48, 30);
    ctx.fillStyle = '#0f172a';
    ctx.fillRect(154, y + 15, 36, 7);
    ctx.fillRect(154, y + 27, 36, 7);

    // Glowing telemetry LEDs
    const ledColor = u === 1 || u === 5 ? '#10b981' : accentHex;
    ectx.fillStyle = ledColor;
    ectx.fillRect(208, y + 15, 18, 6);
    ctx.fillStyle = ledColor;
    ctx.fillRect(208, y + 15, 18, 6);

    ectx.fillStyle = u % 3 === 0 ? '#38bdf8' : ledColor;
    ectx.fillRect(208, y + 28, 8, 6);
    ctx.fillStyle = u % 3 === 0 ? '#38bdf8' : ledColor;
    ctx.fillRect(208, y + 28, 8, 6);
    if (u % 2 === 0) {
      ectx.fillStyle = '#fbbf24';
      ectx.fillRect(220, y + 28, 6, 6);
      ctx.fillStyle = '#fbbf24';
      ctx.fillRect(220, y + 28, 6, 6);
    }
  }

  const map = new THREE.CanvasTexture(cMap);
  map.colorSpace = THREE.SRGBColorSpace;
  const emissiveMap = new THREE.CanvasTexture(cEm);
  emissiveMap.colorSpace = THREE.SRGBColorSpace;
  return { map, emissiveMap };
}

// --- Custom GLSL Fresnel + Scan-Wave + Impact-Ripple Shield Shader ---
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

        // Animated radar scan wave moving vertically
        float scan = smoothstep(0.92, 1.0, sin(vLocalPos.y * 5.2 - uTime * 2.2));
        // Subtle latitude/longitude grid sheen
        float grid = smoothstep(0.94, 1.0, abs(sin(vLocalPos.y * 14.0))) * 0.16;

        // Exact 3D impact shockwave ripple on packet hit
        float dist = length(vLocalPos - uHitPos);
        float ring = smoothstep(0.18, 0.0, abs(dist - uHitTime * 2.2)) * max(0.0, 1.0 - uHitTime * 0.85);
        vec3 impactCol = vec3(1.0, 0.25, 0.45) * ring * 2.2;

        vec3 col = uColor * (fresnel * 1.15 + scan * 0.45 + grid) + impactCol;
        float alpha = (fresnel * 0.82 + scan * 0.28 + grid + ring * 0.9) * uOpacity;
        gl_FragColor = vec4(col, clamp(alpha, 0.0, 0.95));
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

  // Real PBR Image-Based Lighting (RoomEnvironment via PMREMGenerator)
  const pmrem = new THREE.PMREMGenerator(renderer);
  const envTex = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environment = envTex;

  const camera = new THREE.PerspectiveCamera(40, 16 / 9, 0.1, 100);
  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true;
  controls.dampingFactor = 0.055;
  controls.enableZoom = false; // preserve smooth page scroll
  controls.enablePan = false;
  controls.minPolarAngle = 0.24;
  controls.maxPolarAngle = Math.PI * 0.47;
  controls.target.set(0, 1.45, 0);

  // EffectComposer + UnrealBloomPass + OutputPass
  const composer = new EffectComposer(renderer);
  composer.addPass(new RenderPass(scene, camera));
  const bloomPass = new UnrealBloomPass(new THREE.Vector2(960, 460), 0.36, 0.45, 0.78);
  composer.addPass(bloomPass);
  composer.addPass(new OutputPass());

  let camPreset = 'orbit';
  const desiredCamPos = new THREE.Vector3(6.8, 4.1, 7.6);
  let lerpCamera = false;

  function applyResponsiveCamera(snap) {
    const w = stage.clientWidth || 960;
    const h = stage.clientHeight || 460;
    const aspect = w / Math.max(1, h);
    const scale = aspect < 1.15 ? 1.78 : (aspect < 1.45 ? 1.25 : 1.0);
    let base;
    if (camPreset === 'top') base = new THREE.Vector3(0.15, 10.2, 4.4);
    else if (camPreset === 'close') base = new THREE.Vector3(4.0, 2.55, 4.35);
    else base = new THREE.Vector3(6.8, 4.05, 7.45);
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

  // Studio Three-Point Lighting
  const hemi = new THREE.HemisphereLight(0xeef4ff, 0x334155, 0.9);
  scene.add(hemi);

  const keyLight = new THREE.DirectionalLight(0xffffff, 2.2);
  keyLight.position.set(7.5, 12, 6.5);
  keyLight.castShadow = true;
  keyLight.shadow.mapSize.set(2048, 2048);
  keyLight.shadow.camera.near = 2;
  keyLight.shadow.camera.far = 30;
  keyLight.shadow.camera.left = -8;
  keyLight.shadow.camera.right = 8;
  keyLight.shadow.camera.top = 8;
  keyLight.shadow.camera.bottom = -8;
  keyLight.shadow.bias = -0.0004;
  keyLight.shadow.normalBias = 0.02;
  keyLight.shadow.radius = 3;
  scene.add(keyLight);

  const rimBlue = new THREE.PointLight(0x3b82f6, 22, 18, 2);
  rimBlue.position.set(-5.2, 4.2, -4.0);
  scene.add(rimBlue);

  const rimTeal = new THREE.PointLight(0x10b981, 14, 16, 2);
  rimTeal.position.set(5.4, 2.6, -3.6);
  scene.add(rimTeal);

  const coreLight = new THREE.PointLight(0x3b82f6, 12, 10, 2);
  coreLight.position.set(0, 2.0, 0);
  scene.add(coreLight);

  // Shared Procedural Materials
  const brushedAlbedoLight = makeBrushedMetalTexture('#64748b', 0.09);
  const brushedAlbedoDark = makeBrushedMetalTexture('#283548', 0.08);
  const brushedRough = makeRoughnessBrushTexture(45, 110);
  const plinthTexLight = makePlinthTexture(false);
  const plinthTexDark = makePlinthTexture(true);

  const floorMat = new THREE.MeshStandardMaterial({ color: 0xe9eef7, roughness: 0.88, metalness: 0.08 });
  const floor = new THREE.Mesh(new THREE.PlaneGeometry(52, 52), floorMat);
  floor.rotation.x = -Math.PI / 2;
  floor.receiveShadow = true;
  scene.add(floor);

  const grid = new THREE.GridHelper(24, 24, 0xbfd0ea, 0xd7e1f0);
  grid.position.y = 0.006;
  scene.add(grid);

  // Stepped Machined Architectural Plinth
  const plinthMat = new THREE.MeshStandardMaterial({
    map: plinthTexLight,
    roughness: 0.42,
    metalness: 0.35,
  });
  const plinthBase = new THREE.Mesh(new THREE.CylinderGeometry(3.85, 4.18, 0.14, 64), new THREE.MeshStandardMaterial({
    map: brushedAlbedoLight,
    roughnessMap: brushedRough,
    roughness: 0.38,
    metalness: 0.72,
  }));
  plinthBase.position.y = 0.07;
  plinthBase.receiveShadow = true;
  plinthBase.castShadow = true;
  scene.add(plinthBase);

  const plinthTop = new THREE.Mesh(new THREE.CylinderGeometry(3.55, 3.65, 0.08, 64), plinthMat);
  plinthTop.position.y = 0.18;
  plinthTop.receiveShadow = true;
  scene.add(plinthTop);

  const glowBlueMat = new THREE.MeshStandardMaterial({
    color: 0x3b82f6,
    emissive: 0x2563eb,
    emissiveIntensity: 1.9,
    roughness: 0.15,
    metalness: 0.2,
  });
  const plinthRing = new THREE.Mesh(new THREE.TorusGeometry(3.62, 0.026, 16, 80), glowBlueMat);
  plinthRing.rotation.x = Math.PI / 2;
  plinthRing.position.y = 0.22;
  scene.add(plinthRing);

  // Central Vault Pedestal Cradle
  const pedestalMat = new THREE.MeshStandardMaterial({
    map: brushedAlbedoDark,
    roughnessMap: brushedRough,
    roughness: 0.28,
    metalness: 0.86,
  });
  const cradle = new THREE.Mesh(new THREE.CylinderGeometry(0.95, 1.28, 0.38, 6), pedestalMat);
  cradle.position.y = 0.4;
  cradle.castShadow = true;
  cradle.receiveShadow = true;
  scene.add(cradle);

  const cradleGlow = new THREE.Mesh(new THREE.TorusGeometry(0.96, 0.025, 12, 6), glowBlueMat);
  cradleGlow.rotation.x = Math.PI / 2;
  cradleGlow.position.y = 0.59;
  scene.add(cradleGlow);

  // --- Sculpted Multi-Part Floating Sovereign Vault Core ---
  const vaultGroup = new THREE.Group();
  vaultGroup.position.y = 2.02;
  scene.add(vaultGroup);

  const titaniumMat = new THREE.MeshStandardMaterial({
    map: brushedAlbedoLight,
    roughnessMap: brushedRough,
    color: 0x94a3b8,
    metalness: 0.9,
    roughness: 0.24,
  });
  const darkAlloyMat = new THREE.MeshStandardMaterial({
    map: brushedAlbedoDark,
    roughnessMap: brushedRough,
    color: 0x334155,
    metalness: 0.86,
    roughness: 0.28,
  });

  // 3 Stacked Machined Hexagonal Armor Collars with Cooling Fins
  const hexGroup = new THREE.Group();
  for (let i = -1; i <= 1; i++) {
    const rOuter = 1.15 - Math.abs(i) * 0.14;
    const collar = new THREE.Mesh(
      new THREE.TorusGeometry(rOuter, 0.095, 16, 6),
      i === 0 ? titaniumMat : darkAlloyMat
    );
    collar.rotation.x = Math.PI / 2;
    collar.position.y = i * 0.44;
    collar.castShadow = true;
    collar.receiveShadow = true;
    hexGroup.add(collar);

    const trim = new THREE.Mesh(new THREE.TorusGeometry(rOuter + 0.03, 0.018, 12, 6), glowBlueMat);
    trim.rotation.x = Math.PI / 2;
    trim.position.y = i * 0.44;
    hexGroup.add(trim);

    // 6 machined radial fins per collar
    for (let f = 0; f < 6; f++) {
      const ang = (f / 6) * Math.PI * 2 + Math.PI / 6;
      const fin = new THREE.Mesh(new THREE.BoxGeometry(0.14, 0.2, 0.08), i === 0 ? darkAlloyMat : titaniumMat);
      fin.position.set(Math.cos(ang) * rOuter, i * 0.44, Math.sin(ang) * rOuter);
      fin.lookAt(0, i * 0.44, 0);
      fin.castShadow = true;
      hexGroup.add(fin);
    }
  }
  vaultGroup.add(hexGroup);

  // Inner Refractive Cobalt Reactor Crystal + Wireframe Cage
  const crystalMat = new THREE.MeshPhysicalMaterial({
    color: 0x3b82f6,
    emissive: 0x1d4ed8,
    emissiveIntensity: 1.15,
    metalness: 0.15,
    roughness: 0.06,
    clearcoat: 1.0,
    clearcoatRoughness: 0.04,
    ior: 1.55,
    transparent: true,
    opacity: 0.9,
  });
  const crystal = new THREE.Mesh(new THREE.OctahedronGeometry(0.62, 0), crystalMat);
  crystal.castShadow = true;
  vaultGroup.add(crystal);

  const innerCage = new THREE.Mesh(
    new THREE.IcosahedronGeometry(0.84, 1),
    new THREE.MeshBasicMaterial({ color: 0x93c5fd, wireframe: true, transparent: true, opacity: 0.42 })
  );
  vaultGroup.add(innerCage);

  // Counter-Rotating Precision Gyroscope Rings with Bearing Nodes
  const gyro1 = new THREE.Group();
  const g1Ring = new THREE.Mesh(new THREE.TorusGeometry(1.62, 0.036, 16, 96), titaniumMat);
  g1Ring.castShadow = true;
  gyro1.add(g1Ring);
  const g1Glow = new THREE.Mesh(new THREE.TorusGeometry(1.62, 0.014, 10, 96), glowBlueMat);
  gyro1.add(g1Glow);
  for (let b = 0; b < 4; b++) {
    const ba = (b / 4) * Math.PI * 2;
    const pip = new THREE.Mesh(new THREE.BoxGeometry(0.14, 0.14, 0.14), glowBlueMat);
    pip.position.set(Math.cos(ba) * 1.62, Math.sin(ba) * 1.62, 0);
    gyro1.add(pip);
  }
  vaultGroup.add(gyro1);

  const glowEmeraldMat = new THREE.MeshStandardMaterial({
    color: 0x10b981,
    emissive: 0x059669,
    emissiveIntensity: 1.7,
    roughness: 0.2,
  });
  const gyro2 = new THREE.Group();
  gyro2.add(new THREE.Mesh(new THREE.TorusGeometry(1.94, 0.026, 14, 96), glowEmeraldMat));
  gyro2.rotation.x = Math.PI / 3;
  vaultGroup.add(gyro2);

  // Outer Custom GLSL Fresnel + Scan-Wave + Impact-Ripple Shield Dome
  const shieldShaderMat = makeFresnelShieldMaterial();
  const shieldDome = new THREE.Mesh(new THREE.SphereGeometry(2.26, 64, 48), shieldShaderMat);
  vaultGroup.add(shieldDome);

  const shieldWireMat = new THREE.MeshBasicMaterial({
    color: 0x3b82f6,
    wireframe: true,
    transparent: true,
    opacity: 0.12,
  });
  const shieldWire = new THREE.Mesh(new THREE.IcosahedronGeometry(2.28, 2), shieldWireMat);
  vaultGroup.add(shieldWire);

  // --- 6 Detailed Enterprise Server Racks + Optical Fiber Conduits ---
  const rackGroup = new THREE.Group();
  scene.add(rackGroup);
  const fiberBeads = [];
  const rackAccents = ['#3b82f6', '#10b981', '#2563eb', '#06b6d4', '#6366f1', '#10b981'];
  const glassDoorMat = new THREE.MeshPhysicalMaterial({
    color: 0xcbd5e1,
    transparent: true,
    opacity: 0.18,
    roughness: 0.08,
    metalness: 0.1,
    clearcoat: 1.0,
    reflectivity: 0.9,
  });
  const fiberTubeMat = new THREE.MeshStandardMaterial({ color: 0x1e293b, roughness: 0.35, metalness: 0.6 });

  for (let i = 0; i < 6; i++) {
    const ang = (i / 6) * Math.PI * 2;
    const rad = 2.98;
    const rx = Math.cos(ang) * rad;
    const rz = Math.sin(ang) * rad;

    const rack = new THREE.Group();

    // Pedestal base
    const base = new THREE.Mesh(new THREE.BoxGeometry(0.62, 0.08, 0.48), titaniumMat);
    base.position.y = 0.26;
    base.castShadow = true;
    base.receiveShadow = true;
    rack.add(base);

    // Rack chassis with procedural front blade texture & glowing emissive LEDs
    const { map, emissiveMap } = makeRackFaceTextures(rackAccents[i]);
    const faceMat = new THREE.MeshStandardMaterial({
      map,
      emissiveMap,
      emissive: 0xffffff,
      emissiveIntensity: 1.55,
      metalness: 0.62,
      roughness: 0.34,
    });
    const sideMat = new THREE.MeshStandardMaterial({
      map: brushedAlbedoDark,
      roughnessMap: brushedRough,
      color: 0x475569,
      metalness: 0.82,
      roughness: 0.3,
    });
    const chassis = new THREE.Mesh(
      new THREE.BoxGeometry(0.54, 1.08, 0.4),
      [sideMat, sideMat, sideMat, sideMat, faceMat, sideMat]
    );
    chassis.position.y = 0.84;
    chassis.castShadow = true;
    chassis.receiveShadow = true;
    rack.add(chassis);

    // Top bevel crown + status light bar
    const crown = new THREE.Mesh(new THREE.BoxGeometry(0.58, 0.06, 0.44), titaniumMat);
    crown.position.y = 1.41;
    crown.castShadow = true;
    rack.add(crown);

    const statusBar = new THREE.Mesh(
      new THREE.BoxGeometry(0.42, 0.025, 0.03),
      new THREE.MeshStandardMaterial({
        color: rackAccents[i],
        emissive: rackAccents[i],
        emissiveIntensity: 2.0,
      })
    );
    statusBar.position.set(0, 1.445, 0.16);
    rack.add(statusBar);

    // Tinted glass front door panel
    const door = new THREE.Mesh(new THREE.BoxGeometry(0.5, 1.02, 0.018), glassDoorMat);
    door.position.set(0, 0.84, 0.215);
    rack.add(door);

    rack.position.set(rx, 0, rz);
    rack.lookAt(0, 0.84, 0);
    rackGroup.add(rack);

    // Curved optical fiber conduit pipe connecting each rack to central cradle
    const curve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(rx * 0.89, 0.26, rz * 0.89),
      new THREE.Vector3(rx * 0.68, 0.21, rz * 0.68),
      new THREE.Vector3(rx * 0.42, 0.24, rz * 0.42),
      new THREE.Vector3(Math.cos(ang) * 0.96, 0.34, Math.sin(ang) * 0.96),
    ]);
    const tube = new THREE.Mesh(new THREE.TubeGeometry(curve, 24, 0.036, 10, false), fiberTubeMat);
    tube.receiveShadow = true;
    rackGroup.add(tube);

    // Glowing data pulse bead traveling along each fiber conduit
    const bead = new THREE.Mesh(
      new THREE.SphereGeometry(0.048, 10, 10),
      i % 2 === 0 ? glowBlueMat : glowEmeraldMat
    );
    rackGroup.add(bead);
    fiberBeads.push({ bead, curve, offset: i / 6, speed: 0.009 + (i % 3) * 0.002 });
  }

  // --- Ballistic 3D Packet Pool + Spark Shards + Shockwaves ---
  const packetGeo = new THREE.SphereGeometry(0.08, 12, 12);
  const hostileMat = new THREE.MeshStandardMaterial({ color: 0xf43f5e, emissive: 0xe11d48, emissiveIntensity: 2.2 });
  const benignMat = new THREE.MeshStandardMaterial({ color: 0x3b82f6, emissive: 0x2563eb, emissiveIntensity: 1.9 });
  const dockerMat = new THREE.MeshStandardMaterial({ color: 0x10b981, emissive: 0x059669, emissiveIntensity: 2.0 });
  const ringGeo = new THREE.RingGeometry(0.11, 0.17, 28);
  const packets = [];
  const ripples = [];

  let fmode = 'normal';
  let paused = false;
  let inView = true;
  let tick = 0;
  let hitElapsed = 10.0;
  let raf = 0;

  function spawnPacket() {
    const theta = Math.random() * Math.PI * 2;
    const phi = (Math.random() - 0.1) * Math.PI * 0.52;
    const dist = 5.4 + Math.random() * 1.4;
    const hostileRate = fmode === 'ddos' ? 0.8 : (fmode === 'docker' ? 0.14 : 0.44);
    const hostile = Math.random() < hostileRate;
    const mesh = new THREE.Mesh(packetGeo, hostile ? hostileMat : (fmode === 'docker' ? dockerMat : benignMat));
    const start = new THREE.Vector3(
      Math.cos(phi) * Math.cos(theta) * dist,
      2.02 + Math.sin(phi) * dist * 0.72,
      Math.cos(phi) * Math.sin(theta) * dist
    );
    if (start.y < 0.55) start.y = 0.55 + Math.random() * 1.4;
    mesh.position.copy(start);
    scene.add(mesh);

    const end = new THREE.Vector3(0, 2.02, 0);
    const mid = start.clone().lerp(end, 0.5);
    mid.y += (Math.random() - 0.2) * 1.5;
    packets.push({
      mesh,
      curve: new THREE.QuadraticBezierCurve3(start, mid, end),
      t: 0,
      speed: (fmode === 'ddos' ? 0.022 : 0.014) + Math.random() * 0.008,
      hostile,
      deflected: false,
      vel: new THREE.Vector3(),
      life: 1,
    });
  }

  function spawnRipple(pos) {
    const mat = new THREE.MeshBasicMaterial({
      color: 0xfb7185,
      transparent: true,
      opacity: 0.95,
      side: THREE.DoubleSide,
      depthWrite: false,
    });
    const m = new THREE.Mesh(ringGeo, mat);
    m.position.copy(pos);
    m.lookAt(0, 2.02, 0);
    scene.add(m);
    ripples.push({ mesh: m, mat, life: 1, scale: 1 });
  }

  function applyThemeColors() {
    const dark = isDarkTheme();
    const bgHex = dark ? 0x050a14 : 0xeff4fc;
    scene.background = new THREE.Color(bgHex);
    scene.fog = new THREE.FogExp2(bgHex, dark ? 0.044 : 0.032);
    floorMat.color.setHex(dark ? 0x070d1b : 0xe4ebf7);
    plinthMat.map = dark ? plinthTexDark : plinthTexLight;
    plinthMat.needsUpdate = true;
    grid.material.color.setHex(dark ? 0x1a2a47 : 0xbfd0ea);
    hemi.intensity = dark ? 0.65 : 1.0;
    keyLight.intensity = dark ? 1.85 : 2.3;
    rimBlue.intensity = dark ? 30 : 18;
    rimTeal.intensity = dark ? 20 : 12;
    bloomPass.strength = dark ? 0.42 : 0.16;
    bloomPass.threshold = dark ? 0.72 : 0.9;
    shieldShaderMat.uniforms.uOpacity.value = dark ? 0.78 : 0.56;
    shieldWireMat.opacity = dark ? 0.16 : 0.1;
    if (fmode === 'normal') {
      shieldShaderMat.uniforms.uColor.value.setHex(dark ? 0x60a5fa : 0x0b57d0);
      shieldWireMat.color.setHex(dark ? 0x60a5fa : 0x0b57d0);
    }
  }

  applyThemeColors();
  applyResponsiveCamera(true);

  const themeObs = new MutationObserver(applyThemeColors);
  themeObs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });

  const resizeHandler = () => applyResponsiveCamera(false);
  window.addEventListener('resize', resizeHandler);

  const io = new IntersectionObserver((entries) => {
    inView = entries.some((e) => e.isIntersecting);
  }, { threshold: 0.05 });
  io.observe(stage);

  const modeBtns = document.querySelectorAll('[data-fmode]');
  modeBtns.forEach((btn) => {
    btn.onclick = () => {
      fmode = btn.dataset.fmode;
      modeBtns.forEach((b) => b.classList.toggle('active', b === btn));
      const c = fmode === 'ddos' ? 0xf43f5e : (fmode === 'docker' ? 0x10b981 : (isDarkTheme() ? 0x60a5fa : 0x0b57d0));
      shieldShaderMat.uniforms.uColor.value.setHex(c);
      shieldWireMat.color.setHex(c);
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

  const vaultCenter = new THREE.Vector3(0, 2.02, 0);
  const tmpPos = new THREE.Vector3();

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

      vaultGroup.position.y = 2.02 + Math.sin(t * 1.1) * 0.09;
      hexGroup.rotation.y += 0.004;
      crystal.rotation.y -= 0.011;
      crystal.rotation.x = Math.sin(t * 0.8) * 0.22;
      innerCage.rotation.y += 0.006;
      crystalMat.emissiveIntensity = 1.05 + Math.sin(t * 2.4) * 0.22 + (fmode === 'ddos' ? 0.35 : 0);
      gyro1.rotation.z += 0.01;
      gyro1.rotation.x = 0.45 + Math.sin(t * 0.5) * 0.18;
      gyro2.rotation.y -= 0.0085;
      gyro2.rotation.z = Math.cos(t * 0.42) * 0.3;
      shieldWire.rotation.y -= 0.002;
      rackGroup.rotation.y += 0.0018;

      fiberBeads.forEach((fb) => {
        fb.offset = (fb.offset + (fmode === 'docker' ? fb.speed * 1.8 : fb.speed)) % 1;
        fb.curve.getPoint(fb.offset, fb.bead.position);
      });

      const rate = fmode === 'ddos' ? 0.55 : (fmode === 'docker' ? 0.24 : 0.18);
      if (Math.random() < rate && packets.length < 44) spawnPacket();

      for (let i = packets.length - 1; i >= 0; i--) {
        const p = packets[i];
        if (!p.deflected) {
          p.t += p.speed;
          if (p.t >= 1) {
            scene.remove(p.mesh);
            packets.splice(i, 1);
            continue;
          }
          p.curve.getPoint(p.t, tmpPos);
          p.mesh.position.copy(tmpPos);
          const d = tmpPos.distanceTo(vaultCenter);
          if (p.hostile && d <= 2.34) {
            p.deflected = true;
            p.vel.copy(tmpPos).sub(vaultCenter).normalize().multiplyScalar(0.11);
            p.vel.x += (Math.random() - 0.5) * 0.06;
            p.vel.y += 0.04;
            spawnRipple(tmpPos);
            // Trigger GLSL shader hit impact pulse in local shield space
            shieldShaderMat.uniforms.uHitPos.value.copy(tmpPos).sub(vaultGroup.position);
            hitElapsed = 0.0;
          } else if (!p.hostile && d <= 0.85) {
            scene.remove(p.mesh);
            packets.splice(i, 1);
          }
        } else {
          p.mesh.position.add(p.vel);
          p.vel.y -= 0.003;
          p.life -= 0.04;
          p.mesh.scale.setScalar(Math.max(0.01, p.life));
          if (p.life <= 0) {
            scene.remove(p.mesh);
            packets.splice(i, 1);
          }
        }
      }

      for (let j = ripples.length - 1; j >= 0; j--) {
        const rp = ripples[j];
        rp.scale += 0.18;
        rp.life -= 0.045;
        rp.mesh.scale.setScalar(rp.scale);
        rp.mat.opacity = Math.max(0, rp.life);
        if (rp.life <= 0) {
          scene.remove(rp.mesh);
          rp.mat.dispose();
          ripples.splice(j, 1);
        }
      }

      if (tick % 24 === 0) {
        const hb = document.getElementById('hudBlk');
        const ha = document.getElementById('hudAll');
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
