// Open Server Firewall (OSFW) — Real Three.js WebGL PBR 3D Sovereign Vault
// Loaded on demand by openserverfirewall.com via ES importmap.
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';

let activeCleanup = null;

function isDarkTheme() {
  return document.documentElement.dataset.theme === 'dark';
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
  renderer.toneMappingExposure = 1.08;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFSoftShadowMap;

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(42, 16 / 9, 0.1, 100);

  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true;
  controls.dampingFactor = 0.06;
  controls.enableZoom = false; // never hijack page scrolling
  controls.enablePan = false;
  controls.minPolarAngle = 0.22;
  controls.maxPolarAngle = Math.PI * 0.48;
  controls.target.set(0, 1.35, 0);

  // Camera framing adapts cleanly to narrow mobile viewports (no clipping!)
  let camPreset = 'orbit';
  let desiredCamPos = new THREE.Vector3(6.8, 4.3, 7.6);
  let lerpCamera = false;

  function applyResponsiveCamera(snap) {
    const w = stage.clientWidth || 960;
    const h = stage.clientHeight || 460;
    const aspect = w / Math.max(1, h);
    const scale = aspect < 1.15 ? 1.82 : (aspect < 1.45 ? 1.28 : 1.0);
    let base;
    if (camPreset === 'top') base = new THREE.Vector3(0.1, 10.6, 4.2);
    else if (camPreset === 'close') base = new THREE.Vector3(4.1, 2.7, 4.5);
    else base = new THREE.Vector3(6.9, 4.2, 7.5);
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
  }

  // Lighting rig (studio daylight / sleek dark obsidian parity)
  const hemi = new THREE.HemisphereLight(0xeef4ff, 0x334155, 1.1);
  scene.add(hemi);

  const keyLight = new THREE.DirectionalLight(0xffffff, 2.1);
  keyLight.position.set(7, 11, 6);
  keyLight.castShadow = true;
  keyLight.shadow.mapSize.width = 2048;
  keyLight.shadow.mapSize.height = 2048;
  keyLight.shadow.camera.near = 2;
  keyLight.shadow.camera.far = 28;
  keyLight.shadow.camera.left = -7.5;
  keyLight.shadow.camera.right = 7.5;
  keyLight.shadow.camera.top = 7.5;
  keyLight.shadow.camera.bottom = -7.5;
  keyLight.shadow.bias = -0.0004;
  keyLight.shadow.radius = 3;
  scene.add(keyLight);

  const cobaltRim = new THREE.PointLight(0x3b82f6, 18, 18, 2);
  cobaltRim.position.set(-4.5, 3.8, -3.5);
  scene.add(cobaltRim);

  const emeraldRim = new THREE.PointLight(0x10b981, 12, 16, 2);
  emeraldRim.position.set(4.8, 2.2, -3.2);
  scene.add(emeraldRim);

  const coreLight = new THREE.PointLight(0x2563eb, 9, 10, 2);
  coreLight.position.set(0, 1.9, 0);
  scene.add(coreLight);

  // Grounded Studio Floor & Concentric Architectural Plinth
  const floorGeo = new THREE.PlaneGeometry(46, 46);
  const floorMat = new THREE.MeshStandardMaterial({ color: 0xecf1fa, roughness: 0.92, metalness: 0.04 });
  const floor = new THREE.Mesh(floorGeo, floorMat);
  floor.rotation.x = -Math.PI / 2;
  floor.receiveShadow = true;
  scene.add(floor);

  const grid = new THREE.GridHelper(22, 22, 0xcbd5e1, 0xdbe3f0);
  grid.position.y = 0.006;
  scene.add(grid);

  const plinthMat = new THREE.MeshStandardMaterial({ color: 0xdbe4f3, roughness: 0.48, metalness: 0.35 });
  const plinth = new THREE.Mesh(new THREE.CylinderGeometry(3.65, 3.9, 0.16, 48), plinthMat);
  plinth.position.y = 0.08;
  plinth.receiveShadow = true;
  plinth.castShadow = true;
  scene.add(plinth);

  const plinthTrimMat = new THREE.MeshStandardMaterial({ color: 0x0b57d0, emissive: 0x0b57d0, emissiveIntensity: 0.5, roughness: 0.2, metalness: 0.6 });
  const plinthRing = new THREE.Mesh(new THREE.TorusGeometry(3.66, 0.03, 12, 64), plinthTrimMat);
  plinthRing.rotation.x = Math.PI / 2;
  plinthRing.position.y = 0.16;
  scene.add(plinthRing);

  // Main Sovereign Vault Assembly
  const vaultGroup = new THREE.Group();
  vaultGroup.position.y = 1.85;
  scene.add(vaultGroup);

  // Brushed Titanium Stacked Hexagonal Armor Rings
  const metalMat = new THREE.MeshStandardMaterial({ color: 0x1e293b, metalness: 0.85, roughness: 0.22 });
  const accentMetalMat = new THREE.MeshStandardMaterial({ color: 0x0b57d0, metalness: 0.68, roughness: 0.26, emissive: 0x0b57d0, emissiveIntensity: 0.22 });

  const hexGroup = new THREE.Group();
  for (let i = -1; i <= 1; i++) {
    const ring = new THREE.Mesh(
      new THREE.CylinderGeometry(1.18 - Math.abs(i) * 0.14, 1.24 - Math.abs(i) * 0.14, 0.18, 6, 1, true),
      i === 0 ? accentMetalMat : metalMat
    );
    ring.position.y = i * 0.42;
    ring.castShadow = true;
    ring.receiveShadow = true;
    hexGroup.add(ring);

    const lip = new THREE.Mesh(
      new THREE.TorusGeometry(1.2 - Math.abs(i) * 0.14, 0.032, 10, 6),
      i === 0 ? plinthTrimMat : metalMat
    );
    lip.rotation.x = Math.PI / 2;
    lip.position.y = i * 0.42 + 0.09;
    lip.castShadow = true;
    hexGroup.add(lip);
  }
  vaultGroup.add(hexGroup);

  // Inner Glowing Cobalt Crystal Core
  const crystalMat = new THREE.MeshPhysicalMaterial({
    color: 0x2563eb,
    emissive: 0x1d4ed8,
    emissiveIntensity: 0.65,
    metalness: 0.18,
    roughness: 0.1,
    clearcoat: 1.0,
    clearcoatRoughness: 0.08,
    transparent: true,
    opacity: 0.92,
  });
  const crystal = new THREE.Mesh(new THREE.OctahedronGeometry(0.68, 0), crystalMat);
  crystal.castShadow = true;
  vaultGroup.add(crystal);

  // 2 Counter-Rotating Precision Gyroscope Shield Rings (L3/L4 & L7 WAAP)
  const gyro1 = new THREE.Mesh(
    new THREE.TorusGeometry(1.62, 0.038, 16, 80),
    new THREE.MeshStandardMaterial({ color: 0x3b82f6, metalness: 0.78, roughness: 0.2, emissive: 0x1d4ed8, emissiveIntensity: 0.35 })
  );
  gyro1.castShadow = true;
  vaultGroup.add(gyro1);

  const gyro2 = new THREE.Mesh(
    new THREE.TorusGeometry(1.94, 0.028, 14, 80),
    new THREE.MeshStandardMaterial({ color: 0x10b981, metalness: 0.72, roughness: 0.25, emissive: 0x059669, emissiveIntensity: 0.35 })
  );
  gyro2.rotation.x = Math.PI / 3;
  vaultGroup.add(gyro2);

  // Outer Geodesic Energy Shield Lattice + Subtle Translucent Dome
  const shieldWireMat = new THREE.MeshBasicMaterial({
    color: 0x2563eb,
    wireframe: true,
    transparent: true,
    opacity: 0.22,
  });
  const shieldWire = new THREE.Mesh(new THREE.IcosahedronGeometry(2.26, 2), shieldWireMat);
  vaultGroup.add(shieldWire);

  const shieldGlassMat = new THREE.MeshPhysicalMaterial({
    color: 0x3b82f6,
    transparent: true,
    opacity: 0.055,
    roughness: 0.15,
    metalness: 0.05,
    depthWrite: false,
    side: THREE.FrontSide,
  });
  const shieldGlass = new THREE.Mesh(new THREE.IcosahedronGeometry(2.23, 2), shieldGlassMat);
  vaultGroup.add(shieldGlass);

  // 6 Physical Orbiting Server Blade Towers around the Concentric Plinth
  const bladeColors = [0x0b57d0, 0x059669, 0x2563eb, 0x0ea5e9, 0x6366f1, 0x10b981];
  const blades = [];
  const bladeChassisMat = new THREE.MeshStandardMaterial({ color: 0x0f172a, metalness: 0.75, roughness: 0.32 });
  const bladeGroup = new THREE.Group();
  scene.add(bladeGroup);

  for (let i = 0; i < 6; i++) {
    const ang = (i / 6) * Math.PI * 2;
    const rad = 3.02;
    const tower = new THREE.Group();
    const body = new THREE.Mesh(new THREE.BoxGeometry(0.42, 0.92, 0.32), bladeChassisMat);
    body.position.y = 0.62;
    body.castShadow = true;
    body.receiveShadow = true;
    tower.add(body);

    const ledMat = new THREE.MeshStandardMaterial({
      color: bladeColors[i],
      emissive: bladeColors[i],
      emissiveIntensity: 1.4,
      roughness: 0.2,
    });
    for (let s = 0; s < 3; s++) {
      const strip = new THREE.Mesh(new THREE.BoxGeometry(0.28, 0.045, 0.03), ledMat);
      strip.position.set(0, 0.42 + s * 0.21, 0.165);
      tower.add(strip);
    }

    tower.position.set(Math.cos(ang) * rad, 0, Math.sin(ang) * rad);
    tower.lookAt(0, 0.62, 0);
    bladeGroup.add(tower);
    blades.push({ tower, ledMat, baseY: 0 });
  }

  // Ballistic 3D Packet Pool + Expanding Shockwave Rings
  const packetGeo = new THREE.SphereGeometry(0.085, 10, 10);
  const hostileMat = new THREE.MeshBasicMaterial({ color: 0xf43f5e });
  const benignMat = new THREE.MeshBasicMaterial({ color: 0x2563eb });
  const dockerMat = new THREE.MeshBasicMaterial({ color: 0x10b981 });
  const ringGeo = new THREE.RingGeometry(0.11, 0.17, 24);
  const packets = [];
  const ripples = [];

  let fmode = 'normal';
  let paused = false;
  let inView = true;
  let tick = 0;
  let raf = 0;

  function spawnPacket() {
    const theta = Math.random() * Math.PI * 2;
    const phi = (Math.random() - 0.15) * Math.PI * 0.55;
    const dist = 5.4 + Math.random() * 1.4;
    const hostileRate = fmode === 'ddos' ? 0.78 : (fmode === 'docker' ? 0.14 : 0.44);
    const hostile = Math.random() < hostileRate;
    const mesh = new THREE.Mesh(packetGeo, hostile ? hostileMat : (fmode === 'docker' ? dockerMat : benignMat));
    const start = new THREE.Vector3(
      Math.cos(phi) * Math.cos(theta) * dist,
      1.85 + Math.sin(phi) * dist * 0.75,
      Math.cos(phi) * Math.sin(theta) * dist
    );
    if (start.y < 0.4) start.y = 0.4 + Math.random() * 1.5;
    mesh.position.copy(start);
    scene.add(mesh);

    const end = new THREE.Vector3(0, 1.85, 0);
    const mid = start.clone().lerp(end, 0.5);
    mid.y += (Math.random() - 0.2) * 1.6;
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
      color: 0xf43f5e,
      transparent: true,
      opacity: 0.9,
      side: THREE.DoubleSide,
      depthWrite: false,
    });
    const m = new THREE.Mesh(ringGeo, mat);
    m.position.copy(pos);
    m.lookAt(0, 1.85, 0);
    scene.add(m);
    ripples.push({ mesh: m, mat, life: 1, scale: 1 });
  }

  function applyThemeColors() {
    const dark = isDarkTheme();
    const bgHex = dark ? 0x060b16 : 0xf2f6fd;
    scene.background = new THREE.Color(bgHex);
    scene.fog = new THREE.FogExp2(bgHex, dark ? 0.042 : 0.036);
    floorMat.color.setHex(dark ? 0x080f1f : 0xeaf0fa);
    plinthMat.color.setHex(dark ? 0x111c32 : 0xdbe4f3);
    metalMat.color.setHex(dark ? 0x334155 : 0x1e293b);
    bladeChassisMat.color.setHex(dark ? 0x1e293b : 0x0f172a);
    grid.material.color.setHex(dark ? 0x1d2d4a : 0xcbd5e1);
    shieldWireMat.color.setHex(dark ? 0x60a5fa : 0x0b57d0);
    shieldWireMat.opacity = dark ? 0.28 : 0.2;
    shieldGlassMat.opacity = dark ? 0.08 : 0.045;
    hemi.intensity = dark ? 0.72 : 1.18;
    keyLight.intensity = dark ? 1.6 : 2.15;
    cobaltRim.intensity = dark ? 26 : 16;
    emeraldRim.intensity = dark ? 18 : 10;
    hostileMat.color.setHex(dark ? 0xfb7185 : 0xe11d48);
    benignMat.color.setHex(dark ? 0x60a5fa : 0x0b57d0);
    dockerMat.color.setHex(dark ? 0x34d399 : 0x059669);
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

  // Wire toolbar controls cleanly
  const modeBtns = document.querySelectorAll('[data-fmode]');
  modeBtns.forEach((btn) => {
    btn.onclick = () => {
      fmode = btn.dataset.fmode;
      modeBtns.forEach((b) => b.classList.toggle('active', b === btn));
      shieldWireMat.color.setHex(fmode === 'ddos' ? 0xf43f5e : (fmode === 'docker' ? 0x10b981 : (isDarkTheme() ? 0x60a5fa : 0x0b57d0)));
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

  const vaultCenter = new THREE.Vector3(0, 1.85, 0);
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
      vaultGroup.position.y = 1.85 + Math.sin(t * 1.1) * 0.1;
      hexGroup.rotation.y += 0.0045;
      crystal.rotation.y -= 0.012;
      crystal.rotation.x = Math.sin(t * 0.8) * 0.25;
      crystalMat.emissiveIntensity = 0.55 + Math.sin(t * 2.2) * 0.18 + (fmode === 'ddos' ? 0.25 : 0);
      gyro1.rotation.z += 0.011;
      gyro1.rotation.x = 0.48 + Math.sin(t * 0.5) * 0.2;
      gyro2.rotation.y -= 0.009;
      gyro2.rotation.z = Math.cos(t * 0.4) * 0.35;
      shieldWire.rotation.y -= 0.0022;
      bladeGroup.rotation.y += 0.0025;

      // Spawn incoming packets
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
          if (p.hostile && d <= 2.32) {
            p.deflected = true;
            p.vel.copy(tmpPos).sub(vaultCenter).normalize().multiplyScalar(0.11);
            p.vel.x += (Math.random() - 0.5) * 0.06;
            p.vel.y += 0.04;
            spawnRipple(tmpPos);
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

    renderer.render(scene, camera);
  }
  animate();

  activeCleanup = () => {
    cancelAnimationFrame(raf);
    themeObs.disconnect();
    io.disconnect();
    window.removeEventListener('resize', resizeHandler);
    controls.dispose();
    packets.forEach((p) => scene.remove(p.mesh));
    ripples.forEach((r) => { scene.remove(r.mesh); r.mat.dispose(); });
    renderer.dispose();
  };
}
