import React, { useState, useEffect } from 'react';
import {
  SafeAreaView,
  ScrollView,
  View,
  Text,
  TouchableOpacity,
  Switch,
  Modal,
  TextInput,
  StatusBar,
  StyleSheet,
  Platform,
  ActivityIndicator,
} from 'react-native';

let SecureStore = null;
try {
  SecureStore = require('expo-secure-store');
} catch {
  SecureStore = null;
}

const memoryFallbackStore = {};

const DEVICE_PROFILES = {
  camera: { label: '📷 IP-Камера', minMbps: 1.4, maxMbps: 2.1, ppsPerMbps: 120 },
  plug: { label: '🔌 Розетка', minMbps: 0.1, maxMbps: 0.16, ppsPerMbps: 90 },
  lock: { label: '🔐 Замок', minMbps: 0.07, maxMbps: 0.12, ppsPerMbps: 80 },
  thermo: { label: '🌡 Датчик', minMbps: 0.04, maxMbps: 0.08, ppsPerMbps: 60 },
  lamp: { label: '💡 Лампа', minMbps: 0.05, maxMbps: 0.09, ppsPerMbps: 70 },
};

const LOAD_LEVELS = {
  normal: { label: 'Нормальне', range: '0–5 Мб/с', color: '#34D399' },
  warning: { label: 'Небезпечне', range: '5–10 Мб/с', color: '#FBBF24' },
  critical: { label: 'Критичне', range: '> 10 Мб/с', color: '#FB7185' },
};

const getLoadLevel = (mbps) => {
  if (mbps > 10) return LOAD_LEVELS.critical;
  if (mbps > 5) return LOAD_LEVELS.warning;
  return LOAD_LEVELS.normal;
};

const getTimeStr = () => {
  const now = new Date();
  return now.toTimeString().split(' ')[0];
};

const generateMac = () => {
  const prefixes = ['A4:CF:12', '24:6F:28', '5C:CF:7F', '84:CC:A8'];
  const prefix = prefixes[Math.floor(Math.random() * prefixes.length)];
  const hex = () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0').toUpperCase();
  return `${prefix}:${hex()}:${hex()}:${hex()}`;
};

const STORE_AUTH_KEY = 'dazh806_auth_v2';
const STORE_LOCKOUT_KEY = 'dazh806_lockout_v2';
const SESSION_IDLE_TIMEOUT_SEC = 60;
const KDF_ITERATIONS = 2000;
const WEAK_PINS = new Set([
  '000000',
  '111111',
  '222222',
  '123456',
  '654321',
  '999999',
  '123123',
  '012345',
]);

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const rotr = (n, x) => (x >>> n) | (x << (32 - n));

const sha256Hex = (input) => {
  const utf8 = unescape(encodeURIComponent(String(input)));
  const bytes = [];
  for (let i = 0; i < utf8.length; i++) {
    bytes.push(utf8.charCodeAt(i));
  }
  const bitLen = bytes.length * 8;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) {
    bytes.push(0x00);
  }
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  bytes.push((highBits >>> 24) & 0xff, (highBits >>> 16) & 0xff, (highBits >>> 8) & 0xff, highBits & 0xff);
  bytes.push((lowBits >>> 24) & 0xff, (lowBits >>> 16) & 0xff, (lowBits >>> 8) & 0xff, lowBits & 0xff);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Array(64);
  for (let i = 0; i < bytes.length; i += 64) {
    for (let j = 0; j < 16; j++) {
      const idx = i + j * 4;
      w[j] = ((bytes[idx] << 24) | (bytes[idx + 1] << 16) | (bytes[idx + 2] << 8) | bytes[idx + 3]) >>> 0;
    }
    for (let j = 16; j < 64; j++) {
      const s0 = rotr(7, w[j - 15]) ^ rotr(18, w[j - 15]) ^ (w[j - 15] >>> 3);
      const s1 = rotr(17, w[j - 2]) ^ rotr(19, w[j - 2]) ^ (w[j - 2] >>> 10);
      w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let j = 0; j < 64; j++) {
      const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[j] + w[j]) >>> 0;
      const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, '0'))
    .join('');
};

const generateSaltHex = () => {
  const arr = new Uint8Array(16);
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(arr);
  } else {
    for (let i = 0; i < arr.length; i++) {
      arr[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(arr)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
};

const hashPinKdf = (pin, salt, iterations = KDF_ITERATIONS) => {
  let digest = sha256Hex(`${salt}:${String(pin)}:dazh806_kdf_v2`);
  for (let i = 1; i < iterations; i++) {
    digest = sha256Hex(`${digest}:${salt}:${i}`);
  }
  return digest;
};

const constantTimeEqual = (a, b) => {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
};

const safeStoreGet = async (key) => {
  try {
    if (SecureStore && typeof SecureStore.getItemAsync === 'function') {
      const raw = await SecureStore.getItemAsync(key);
      return { value: raw ? JSON.parse(raw) : null, fallback: false };
    }
  } catch {
  }
  return { value: memoryFallbackStore[key] || null, fallback: true };
};

const safeStoreSet = async (key, value) => {
  memoryFallbackStore[key] = value;
  try {
    if (SecureStore && typeof SecureStore.setItemAsync === 'function') {
      await SecureStore.setItemAsync(key, JSON.stringify(value));
      return { fallback: false };
    }
  } catch {
  }
  return { fallback: true };
};

const safeStoreDelete = async (key) => {
  delete memoryFallbackStore[key];
  try {
    if (SecureStore && typeof SecureStore.deleteItemAsync === 'function') {
      await SecureStore.deleteItemAsync(key);
      return { fallback: false };
    }
  } catch {
  }
  return { fallback: true };
};

const SAFE_DEVICE_NAME_REGEX = /^[a-zA-Zа-яА-ЯіІїЇєЄґҐ0-9\s\-_()]{2,32}$/;
const INJECTION_PATTERN = /(<|>|script|select|drop|;|'|\"|\.\.\/)/i;
const DOMAIN_REGEX = /^(?!-)[a-zA-Z0-9-]{1,63}(?<!-)(\.[a-zA-Z0-9-]{1,63})*\.[a-zA-Z]{2,}$/;
const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const GATEWAY_URL_REGEX = new RegExp(
  `^https:\\/\\/((192\\.168\\.${OCTET}\\.${OCTET})|(10\\.${OCTET}\\.${OCTET}\\.${OCTET})|(172\\.(?:1[6-9]|2\\d|3[0-1])\\.${OCTET}\\.${OCTET})|([a-zA-Z0-9-]+\\.local))(:(443|8443))?$`
);
const DEFAULT_BLOCKED_DOMAINS = ['c2-botnet.ru', 'telemetry.iot-cloud.cn', 'ads-tracker.xyz'];
const RATE_LIMIT_PRESETS = [150, 300, 500, 1000];

export default function App() {
  const [isBooting, setIsBooting] = useState(true);
  const [storedAuth, setStoredAuth] = useState(null);
  const [storageWarning, setStorageWarning] = useState(false);
  const [setupOwnerPin, setSetupOwnerPin] = useState('');
  const [setupOperatorPin, setSetupOperatorPin] = useState('');
  const [setupError, setSetupError] = useState('');

  const [currentUser, setCurrentUser] = useState(null);
  const [pinInput, setPinInput] = useState('');
  const [failedAttempts, setFailedAttempts] = useState(0);
  const [lockoutSeconds, setLockoutSeconds] = useState(0);
  const [authError, setAuthError] = useState('');
  const [idleSecondsLeft, setIdleSecondsLeft] = useState(SESSION_IDLE_TIMEOUT_SEC);

  const [devices, setDevices] = useState([]);
  const [killSwitch, setKillSwitch] = useState(false);
  const [anomaly, setAnomaly] = useState(false);
  const [blockedCount, setBlockedCount] = useState(0);
  const [trafficHistory, setTrafficHistory] = useState(Array(20).fill(0));
  const [logs, setLogs] = useState([
    {
      id: 'boot-1',
      time: getTimeStr(),
      type: 'BOOT',
      message: 'Шлюз DAZH806 запущено (Secure Boot v2). Очікування клієнтів у 192.168.4.0/24',
      severity: 'info',
    },
  ]);

  const [addModalVisible, setAddModalVisible] = useState(false);
  const [resetModalVisible, setResetModalVisible] = useState(false);
  const [newName, setNewName] = useState('');
  const [newNameError, setNewNameError] = useState('');
  const [newType, setNewType] = useState('camera');
  const [bannerMsg, setBannerMsg] = useState(null);

  const [activeTab, setActiveTab] = useState('monitor');
  const [dnsSinkholeEnabled, setDnsSinkholeEnabled] = useState(true);
  const [blockedDomains, setBlockedDomains] = useState(DEFAULT_BLOCKED_DOMAINS);
  const [newDomain, setNewDomain] = useState('');
  const [domainError, setDomainError] = useState('');
  const [testDomainInput, setTestDomainInput] = useState('');
  const [testDnsResult, setTestDnsResult] = useState(null);
  const [rateLimitPps, setRateLimitPps] = useState(300);
  const [mdnsProxyEnabled, setMdnsProxyEnabled] = useState(true);
  const [apiMode, setApiMode] = useState('demo');
  const [gatewayUrl, setGatewayUrl] = useState('https://192.168.4.1');
  const [gatewayUrlError, setGatewayUrlError] = useState('');
  const [apiPingResult, setApiPingResult] = useState(null);
  const [isPinging, setIsPinging] = useState(false);

  useEffect(() => {
    let mounted = true;
    const bootstrap = async () => {
      const authRes = await safeStoreGet(STORE_AUTH_KEY);
      const lockRes = await safeStoreGet(STORE_LOCKOUT_KEY);
      if (!mounted) return;
      if (authRes.fallback || lockRes.fallback) {
        setStorageWarning(true);
        pushLog('STORAGE WARN', 'Апаратний Keystore недоступний — активний резервний режим RAM', 'warn');
      }
      if (authRes.value) {
        setStoredAuth(authRes.value);
      }
      if (lockRes.value) {
        const now = Date.now();
        if (lockRes.value.lockedAt && now < lockRes.value.lockedAt) {
          setLockoutSeconds(60);
          setAuthError('Виявлено зміну системного годинника! Блокування подовжено на 60 с.');
          pushLog('CLOCK TAMPER', 'Зафіксовано відкат системного часу під час блокування', 'danger');
        } else {
          const remaining = Math.ceil((lockRes.value.lockoutUntil - now) / 1000);
          if (remaining > 0) {
            setLockoutSeconds(Math.min(60, remaining));
            setAuthError(`Вхід заблоковано ще на ${Math.min(60, remaining)} с (захист Brute-force).`);
          } else {
            setFailedAttempts(lockRes.value.failedAttempts || 0);
          }
        }
      }
      setIsBooting(false);
    };
    bootstrap();
    return () => {
      mounted = false;
    };
  }, []);

  useEffect(() => {
    if (lockoutSeconds <= 0) return;
    const timer = setInterval(() => {
      setLockoutSeconds((sec) => {
        if (sec <= 1) {
          safeStoreDelete(STORE_LOCKOUT_KEY);
          setAuthError('');
          return 0;
        }
        return sec - 1;
      });
    }, 1000);
    return () => clearInterval(timer);
  }, [lockoutSeconds]);

  const resetIdleTimer = () => {
    if (currentUser) {
      setIdleSecondsLeft(SESSION_IDLE_TIMEOUT_SEC);
    }
  };

  useEffect(() => {
    if (!currentUser) return;
    const idleTimer = setInterval(() => {
      setIdleSecondsLeft((prev) => {
        if (prev <= 1) {
          pushLog('SESSION TIMEOUT', `Автовихід ${currentUser.role} після ${SESSION_IDLE_TIMEOUT_SEC} с неактивності`, 'warn');
          setCurrentUser(null);
          setPinInput('');
          setAuthError('Сесію автоматично завершено через неактивність (Idle Timeout)');
          return SESSION_IDLE_TIMEOUT_SEC;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(idleTimer);
  }, [currentUser]);

  const showBanner = (text, tone = 'info') => {
    setBannerMsg({ text, tone });
    setTimeout(() => setBannerMsg(null), 2800);
  };

  const pushLog = (type, message, severity = 'info') => {
    setLogs((prev) => [
      { id: `${Date.now()}-${Math.random()}`, time: getTimeStr(), type, message, severity },
      ...prev.slice(0, 29),
    ]);
  };

  const activeDevices = killSwitch ? [] : devices.filter((d) => !d.isolated);
  const currentMbps = killSwitch
    ? 0
    : Number(activeDevices.reduce((sum, d) => sum + d.currentTraffic, 0).toFixed(2));
  const currentPps = killSwitch
    ? 0
    : activeDevices.reduce(
        (sum, d) =>
          sum +
          (d.status === 'vulnerable'
            ? 1420
            : Math.max(2, Math.round(d.currentTraffic * (DEVICE_PROFILES[d.type]?.ppsPerMbps || 80)))),
        0
      );

  useEffect(() => {
    const interval = setInterval(() => {
      setDevices((prevDevices) => {
        if (killSwitch || prevDevices.length === 0) {
          setTrafficHistory((hist) => [...hist.slice(1), 0]);
          return prevDevices;
        }

        let total = 0;
        const updated = prevDevices.map((dev) => {
          if (dev.isolated) return { ...dev, currentTraffic: 0 };
          const jitter =
            dev.status === 'vulnerable'
              ? Math.random() * 1.4 - 0.5
              : dev.baseTraffic * (Math.random() * 0.16 - 0.08);
          const nextVal = Number(Math.max(0.01, dev.baseTraffic + jitter).toFixed(2));
          total += nextVal;
          return { ...dev, currentTraffic: nextVal };
        });

        setTrafficHistory((hist) => [...hist.slice(1), Number(total.toFixed(2))]);
        return updated;
      });
    }, 1500);

    return () => clearInterval(interval);
  }, [killSwitch]);

  const allocateIp = (list) => {
    const used = new Set(list.map((d) => d.ip));
    for (let i = 2; i <= 16; i++) {
      const candidate = `192.168.4.${i}`;
      if (!used.has(candidate)) return candidate;
    }
    return null;
  };

  const handleProvisioning = async () => {
    const owner = setupOwnerPin.trim();
    const operator = setupOperatorPin.trim();

    if (!/^\d{6}$/.test(owner) || !/^\d{6}$/.test(operator)) {
      setSetupError('Обидва PIN-коди мають складатися рівно з 6 цифр');
      return;
    }
    if (WEAK_PINS.has(owner) || WEAK_PINS.has(operator) || /^(\d)\1{5}$/.test(owner) || /^(\d)\1{5}$/.test(operator)) {
      setSetupError('Занадто слабкий PIN-код (заборонено 000000, 123456, однакові цифри тощо)');
      return;
    }
    if (owner === operator) {
      setSetupError('PIN-коди Власника та Оператора мають відрізнятися');
      return;
    }

    const salt = generateSaltHex();
    const ownerHash = hashPinKdf(owner, salt, KDF_ITERATIONS);
    const operatorHash = hashPinKdf(operator, salt, KDF_ITERATIONS);

    const authPayload = { salt, iterations: KDF_ITERATIONS, ownerHash, operatorHash };
    const saveRes = await safeStoreSet(STORE_AUTH_KEY, authPayload);
    if (saveRes.fallback) {
      setStorageWarning(true);
      pushLog('STORAGE WARN', 'Секрети збережено в RAM (Keystore недоступний)', 'warn');
    }
    setStoredAuth(authPayload);
    setSetupOwnerPin('');
    setSetupOperatorPin('');
    setSetupError('');
    pushLog('PROVISIONING', `Згенеровано сіль та збережено KDF (${KDF_ITERATIONS} раундів SHA-256)`, 'info');
  };

  const handleLogin = async () => {
    if (lockoutSeconds > 0 || !storedAuth) return;
    const cleaned = pinInput.trim();
    if (!/^\d{6}$/.test(cleaned)) {
      setAuthError('PIN-код має складатися рівно з 6 цифр');
      return;
    }

    const iterations = storedAuth.iterations || KDF_ITERATIONS;
    const candidateHash = hashPinKdf(cleaned, storedAuth.salt, iterations);
    let matched = null;
    if (constantTimeEqual(candidateHash, storedAuth.ownerHash)) {
      matched = { role: 'OWNER', label: 'Власник (Owner)' };
    } else if (constantTimeEqual(candidateHash, storedAuth.operatorHash)) {
      matched = { role: 'OPERATOR', label: 'Оператор (HoReCa)' };
    }

    if (matched) {
      setCurrentUser(matched);
      setIdleSecondsLeft(SESSION_IDLE_TIMEOUT_SEC);
      setPinInput('');
      setFailedAttempts(0);
      setAuthError('');
      await safeStoreDelete(STORE_LOCKOUT_KEY);
      pushLog('AUTH OK', `Успішний вхід: ${matched.label} (KDF SHA-256 + RBAC)`, 'info');
      showBanner(`Вітаємо! Роль: ${matched.label}`, 'success');
    } else {
      const nextFails = failedAttempts + 1;
      setPinInput('');
      if (nextFails >= 5) {
        const now = Date.now();
        const lockoutUntil = now + 60 * 1000;
        setLockoutSeconds(60);
        setFailedAttempts(0);
        await safeStoreSet(STORE_LOCKOUT_KEY, { failedAttempts: 0, lockedAt: now, lockoutUntil });
        setAuthError('Перевищено ліміт спроб! Вхід заблоковано на 60 с (збережено в Keystore).');
        pushLog('BRUTE-FORCE', '5 невдалих спроб — персистентне блокування (60 с)', 'danger');
      } else {
        setFailedAttempts(nextFails);
        await safeStoreSet(STORE_LOCKOUT_KEY, { failedAttempts: nextFails, lockedAt: 0, lockoutUntil: 0 });
        setAuthError(`Невірний PIN-код. Залишилось спроб: ${5 - nextFails}`);
        pushLog('AUTH FAIL', `Невдала спроба автентифікації (${nextFails}/5)`, 'warn');
      }
    }
  };

  const handleLogout = () => {
    if (currentUser) {
      pushLog('AUTH', `Завершення сесії користувача ${currentUser.role}`, 'info');
    }
    setCurrentUser(null);
    setPinInput('');
    setAuthError('');
    setIdleSecondsLeft(SESSION_IDLE_TIMEOUT_SEC);
  };

  const confirmFactoryReset = async () => {
    if (currentUser?.role !== 'OWNER') {
      setResetModalVisible(false);
      pushLog('RBAC DENY', 'Спроба Factory Reset без прав OWNER заблокована', 'danger');
      showBanner('Factory Reset доступний лише власнику (OWNER)', 'danger');
      return;
    }

    await safeStoreDelete(STORE_AUTH_KEY);
    await safeStoreDelete(STORE_LOCKOUT_KEY);

    setResetModalVisible(false);
    setKillSwitch(false);
    setAnomaly(false);
    setBlockedCount(0);
    setDevices([]);
    setTrafficHistory(Array(20).fill(0));
    setDnsSinkholeEnabled(true);
    setBlockedDomains(DEFAULT_BLOCKED_DOMAINS);
    setRateLimitPps(300);
    setMdnsProxyEnabled(true);
    setApiMode('demo');
    setGatewayUrl('https://192.168.4.1');
    setGatewayUrlError('');
    setApiPingResult(null);
    setTestDnsResult(null);
    setActiveTab('monitor');
    setStoredAuth(null);
    setCurrentUser(null);
    setLogs([
      {
        id: `wipe-${Date.now()}`,
        time: getTimeStr(),
        type: 'NVS WIPE',
        message: 'Encrypted NVS та SecureStore очищено. Потрібна повторна активація',
        severity: 'info',
      },
    ]);
  };

  const handleAddDevice = () => {
    const trimmed = newName.trim();

    if (INJECTION_PATTERN.test(trimmed)) {
      setNewNameError('Виявлено заборонені символи (можлива XSS / інʼєкція)!');
      pushLog('INPUT BLOCK', `Заблоковано підозрілий ввід у формі: "${trimmed.slice(0, 24)}"`, 'danger');
      return;
    }

    if (!SAFE_DEVICE_NAME_REGEX.test(trimmed)) {
      setNewNameError('Назва: 2–32 символи (літери, цифри, пробіл, -, _, ())');
      return;
    }

    if (devices.length >= 15) {
      showBanner('Досягнуто ліміт Wi-Fi SoftAP (15/15)', 'warn');
      return;
    }

    const ip = allocateIp(devices);
    if (!ip) return;

    const profile = DEVICE_PROFILES[newType] || DEVICE_PROFILES.plug;
    const baseTraffic = Number(
      (profile.minMbps + Math.random() * (profile.maxMbps - profile.minMbps)).toFixed(2)
    );

    const newDevice = {
      id: `dev-${Date.now()}`,
      name: trimmed,
      type: newType,
      ip,
      mac: generateMac(),
      status: 'safe',
      isolated: false,
      baseTraffic,
      currentTraffic: baseTraffic,
    };

    setDevices((prev) => [...prev, newDevice]);
    pushLog(
      'WPA3/DHCP',
      `Підключено «${newDevice.name}» (${newDevice.ip}). L2 Client Isolation активна`,
      'info'
    );
    setAddModalVisible(false);
    setNewName('');
    setNewNameError('');
    showBanner(`Підключено ${newDevice.name} (${newDevice.ip})`, 'success');
  };

  const toggleIsolation = (id) => {
    if (killSwitch) return;

    setDevices((prev) => {
      const updated = prev.map((d) => {
        if (d.id !== id) return d;
        const nextIso = !d.isolated;
        const profile = DEVICE_PROFILES[d.type] || DEVICE_PROFILES.plug;
        pushLog(
          'ACL',
          nextIso
            ? `Пристрій «${d.name}» (${d.ip}) переведено в карантин`
            : `Відновлено доступ для «${d.name}» (${d.ip})`,
          nextIso ? 'warn' : 'info'
        );
        return {
          ...d,
          isolated: nextIso,
          status: nextIso ? d.status : 'safe',
          baseTraffic: nextIso ? d.baseTraffic : Number(((profile.minMbps + profile.maxMbps) / 2).toFixed(2)),
          currentTraffic: nextIso ? 0 : d.baseTraffic,
        };
      });

      const stillVulnerable = updated.some((d) => d.status === 'vulnerable' && !d.isolated);
      if (!stillVulnerable) setAnomaly(false);
      return updated;
    });
  };

  const removeDevice = (id) => {
    if (currentUser?.role !== 'OWNER') {
      pushLog('RBAC DENY', 'Оператор намагався видалити пристрій — доступ заборонено', 'warn');
      showBanner('Доступ заборонено: потрібна роль OWNER', 'danger');
      return;
    }

    setDevices((prev) => {
      const target = prev.find((d) => d.id === id);
      const filtered = prev.filter((d) => d.id !== id);
      if (target) {
        pushLog('DEAUTH', `Пристрій «${target.name}» (${target.ip}) відключено`, 'info');
      }
      const stillVulnerable = filtered.some((d) => d.status === 'vulnerable' && !d.isolated);
      if (!stillVulnerable) setAnomaly(false);
      return filtered;
    });
  };

  const simulateAttack = (deviceId = null) => {
    if (killSwitch) {
      showBanner('Спочатку вимкніть KILL SWITCH', 'danger');
      return;
    }

    const sampleDomain = blockedDomains[0] || 'c2-botnet.ru';

    if (devices.length === 0 && !deviceId) {
      const testCam = {
        id: `dev-${Date.now()}`,
        name: 'IP-Камера (Тест ботнету)',
        type: 'camera',
        ip: '192.168.4.2',
        mac: generateMac(),
        status: 'vulnerable',
        isolated: false,
        baseTraffic: 12.6,
        currentTraffic: 12.6,
      };
      setDevices([testCam]);
      setAnomaly(true);
      setBlockedCount((c) => c + (dnsSinkholeEnabled ? 2 : 1));
      setTrafficHistory((h) => [...h.slice(1), 12.6]);
      pushLog('RATE LIMIT', `Сплеск 1420 PPS (поріг ${rateLimitPps} PPS) від «${testCam.name}» — обмежено`, 'danger');
      if (dnsSinkholeEnabled) {
        pushLog('DNS SINKHOLE', `Заблоковано запит ${testCam.ip} → ${sampleDomain} (0.0.0.0)`, 'warn');
      }
      showBanner('⚠ Виявлено атаку з тестової IP-камери!', 'danger');
      return;
    }

    const targetId = deviceId || devices.find((d) => !d.isolated)?.id || devices[0]?.id;
    if (!targetId) return;

    setDevices((prev) =>
      prev.map((d) => {
        if (d.id !== targetId) return d;
        pushLog('RATE LIMIT', `Сплеск 1420 PPS (поріг ${rateLimitPps} PPS) від «${d.name}» (${d.mac}) — обмежено`, 'danger');
        if (dnsSinkholeEnabled) {
          pushLog('DNS SINKHOLE', `Заблоковано запит ${d.ip} → ${sampleDomain} (0.0.0.0)`, 'warn');
        }
        showBanner(`⚠ Атака з «${d.name}» заблокована!`, 'danger');
        return { ...d, isolated: false, status: 'vulnerable', baseTraffic: 12.4, currentTraffic: 12.4 };
      })
    );
    setAnomaly(true);
    setBlockedCount((c) => c + (dnsSinkholeEnabled ? 2 : 1));
  };

  const handleToggleDnsSinkhole = (nextVal) => {
    if (currentUser?.role !== 'OWNER') {
      pushLog('RBAC DENY', 'Оператор намагався змінити стан DNS Sinkhole', 'warn');
      showBanner('Зміна DNS-фільтра доступна лише OWNER', 'danger');
      return;
    }
    setDnsSinkholeEnabled(nextVal);
    pushLog('DNS CONFIG', nextVal ? 'DNS Sinkhole увімкнено' : 'DNS Sinkhole вимкнено вручну', nextVal ? 'info' : 'warn');
    showBanner(nextVal ? 'DNS Sinkhole активовано' : 'DNS Sinkhole вимкнено', nextVal ? 'success' : 'warn');
  };

  const handleAddDomain = () => {
    if (currentUser?.role !== 'OWNER') {
      pushLog('RBAC DENY', 'Оператор намагався додати домен у чорний список', 'warn');
      showBanner('Додавати домени може лише OWNER', 'danger');
      return;
    }

    const cleaned = newDomain.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    if (INJECTION_PATTERN.test(newDomain)) {
      setDomainError('Виявлено заборонені символи (XSS / інʼєкція)!');
      pushLog('INPUT BLOCK', `Заблоковано небезпечний ввід у DNS: "${newDomain.slice(0, 24)}"`, 'danger');
      return;
    }
    if (!DOMAIN_REGEX.test(cleaned)) {
      setDomainError('Введіть коректний домен (наприклад: tiktok.com або evil.ru)');
      return;
    }
    if (blockedDomains.includes(cleaned)) {
      setDomainError('Цей домен уже є в чорному списку');
      return;
    }

    setBlockedDomains((prev) => [cleaned, ...prev]);
    setNewDomain('');
    setDomainError('');
    pushLog('DNS BLACKLIST', `Додано домен у чорний список: ${cleaned}`, 'info');
    showBanner(`Домен ${cleaned} додано до DNS Sinkhole`, 'success');
  };

  const handleRemoveDomain = (domain) => {
    if (currentUser?.role !== 'OWNER') {
      pushLog('RBAC DENY', 'Оператор намагався видалити домен із чорного списку', 'warn');
      showBanner('Видаляти домени може лише OWNER', 'danger');
      return;
    }
    setBlockedDomains((prev) => prev.filter((d) => d !== domain));
    pushLog('DNS BLACKLIST', `Видалено домен із чорного списку: ${domain}`, 'info');
    showBanner(`Домен ${domain} видалено`, 'info');
  };

  const handleTestDnsLookup = (customDomain = null) => {
    const raw = (customDomain ?? testDomainInput).trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    if (!DOMAIN_REGEX.test(raw)) {
      setTestDnsResult({
        domain: raw || '—',
        blocked: false,
        text: 'Введіть коректний домен для перевірки',
        tone: 'warn',
      });
      return;
    }

    const isMatched = blockedDomains.some((d) => raw === d || raw.endsWith(`.${d}`));
    if (killSwitch) {
      setTestDnsResult({
        domain: raw,
        blocked: true,
        text: 'DROP (KILL SWITCH ACTIVE) — мережу зупинено',
        tone: 'danger',
      });
      return;
    }

    if (dnsSinkholeEnabled && isMatched) {
      setBlockedCount((c) => c + 1);
      pushLog('DNS SINKHOLE', `Тест-запит до ${raw} → 0.0.0.0 (ЗАБЛОКОВАНО)`, 'warn');
      setTestDnsResult({
        domain: raw,
        blocked: true,
        text: `0.0.0.0 — ЗАБЛОКОВАНО (DNS Sinkhole)`,
        tone: 'danger',
      });
    } else {
      pushLog('DNS ALLOW', `Тест-запит до ${raw} → дозволено (WAN)`, 'info');
      setTestDnsResult({
        domain: raw,
        blocked: false,
        text: dnsSinkholeEnabled
          ? 'Дозволено → перенаправлено до WAN DNS'
          : 'Дозволено (DNS Sinkhole вимкнено)',
        tone: 'success',
      });
    }
  };

  const handleChangeRateLimit = (nextVal) => {
    if (currentUser?.role !== 'OWNER') {
      pushLog('RBAC DENY', 'Оператор намагався змінити поріг Rate Limiter', 'warn');
      showBanner('Зміна порогу PPS доступна лише OWNER', 'danger');
      return;
    }
    const clamped = Math.min(1000, Math.max(50, nextVal));
    setRateLimitPps(clamped);
    pushLog('RATE CONFIG', `Оновлено поріг Rate Limiter: ${clamped} PPS на клієнта`, 'info');
  };

  const handleToggleMdns = (nextVal) => {
    if (currentUser?.role !== 'OWNER') {
      pushLog('RBAC DENY', 'Оператор намагався змінити mDNS Proxy', 'warn');
      showBanner('Налаштування mDNS доступне лише OWNER', 'danger');
      return;
    }
    setMdnsProxyEnabled(nextVal);
    pushLog('MDNS PROXY', nextVal ? 'Ретрансляцію HomeKit/Google Home увімкнено' : 'mDNS Proxy вимкнено', 'info');
  };

  const handleSelectApiMode = (mode) => {
    if (currentUser?.role !== 'OWNER') {
      pushLog('RBAC DENY', 'Оператор намагався змінити режим API шлюзу', 'warn');
      showBanner('Зміна режиму API доступна лише OWNER', 'danger');
      return;
    }
    setApiMode(mode);
    setApiPingResult(null);
    pushLog(
      'API MODE',
      mode === 'live' ? `Активовано Live ESP32 API (${gatewayUrl})` : 'Активовано локальний Demo-режим',
      'info'
    );
    showBanner(mode === 'live' ? 'Режим Live ESP32 API увімкнено' : 'Увімкнено Demo-режим', 'info');
  };

  const handlePingGateway = async () => {
    const cleaned = gatewayUrl.trim().replace(/\/+$/, '');
    if (INJECTION_PATTERN.test(cleaned)) {
      setGatewayUrlError('Виявлено заборонені символи в адресі!');
      pushLog('INPUT BLOCK', `Підозріла адреса API: "${cleaned.slice(0, 28)}"`, 'danger');
      return;
    }
    if (/^http:\/\//i.test(cleaned)) {
      setGatewayUrlError('TLS-захист: відкритий HTTP заборонено, використовуйте лише https://');
      pushLog('TLS BLOCK', `Заблоковано нешифрований HTTP-запит: ${cleaned.slice(0, 32)}`, 'danger');
      return;
    }
    if (!GATEWAY_URL_REGEX.test(cleaned)) {
      setGatewayUrlError('SSRF-захист: дозволено лише https:// + валідна RFC 1918 IP або *.local (порти 443/8443)');
      pushLog('SSRF BLOCK', `Заблоковано запит до недовіреного хоста або порту: ${cleaned.slice(0, 32)}`, 'danger');
      return;
    }

    setGatewayUrlError('');
    setIsPinging(true);
    setApiPingResult(null);

    if (apiMode === 'demo') {
      setTimeout(() => {
        setIsPinging(false);
        setApiPingResult({
          target: `${cleaned}/api/v1/status`,
          text: '200 OK (Demo) • ESP32-S3 + W5500 • TLS 1.3 + mTLS готовий',
          tone: 'success',
        });
        pushLog('API PING', `Demo-перевірка ${cleaned}/api/v1/status — 200 OK`, 'info');
      }, 450);
      return;
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 3000);

    try {
      const response = await fetch(`${cleaned}/api/v1/status`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal: controller.signal,
      });
      clearTimeout(timeoutId);

      if (!response.ok) {
        setApiPingResult({
          target: `${cleaned}/api/v1/status`,
          text: `HTTP ${response.status} — шлюз відхилив запит`,
          tone: 'warn',
        });
        pushLog('API WARN', `Live API повернув HTTP ${response.status}`, 'warn');
      } else {
        setApiPingResult({
          target: `${cleaned}/api/v1/status`,
          text: '200 OK (Live) — апаратний шлюз DAZH806 відповідає',
          tone: 'success',
        });
        pushLog('API OK', `Успішне підключення до Live ESP32 (${cleaned})`, 'info');
      }
    } catch (err) {
      clearTimeout(timeoutId);
      const isTimeout = err?.name === 'AbortError';
      setApiPingResult({
        target: `${cleaned}/api/v1/status`,
        text: isTimeout
          ? 'Таймаут (3 с) — апаратний шлюз не знайдено в локальній мережі'
          : 'Немає зʼєднання — перевірте Wi-Fi або підключіть ESP32-S3',
        tone: 'danger',
      });
      pushLog('API ERR', `Live ESP32 недоступний (${cleaned}): ${isTimeout ? 'Timeout' : 'Network Error'}`, 'warn');
    } finally {
      setIsPinging(false);
    }
  };

  const toggleKillSwitch = () => {
    const next = !killSwitch;
    setKillSwitch(next);
    if (next) {
      setAnomaly(false);
      setTrafficHistory((h) => [...h.slice(1), 0]);
      pushLog('KILL SWITCH', 'Апаратне переривання: вимкнено Wi-Fi SoftAP та порт W5500', 'danger');
      showBanner('KILL SWITCH АКТИВОВАНО! Весь трафік зупинено', 'danger');
    } else {
      pushLog('SYSTEM', 'Штатну роботу шлюзу відновлено', 'info');
      showBanner('Мережу DAZH806 відновлено', 'success');
    }
  };

  const statusColor = killSwitch ? '#FB7185' : anomaly ? '#FBBF24' : '#34D399';
  const oledStatus = killSwitch ? '[KILL SWITCH]' : anomaly ? '[ATTACK BLOCKED]' : '[SECURE]';
  const statusHeadline = killSwitch
    ? 'KILL SWITCH АКТИВНИЙ'
    : anomaly
    ? 'АТАКУ ЗАБЛОКОВАНО • КАРАНТИН'
    : activeDevices.length === 0
    ? 'МЕРЕЖА ЗАХИЩЕНА • ОЧІКУВАННЯ КЛІЄНТІВ'
    : 'МЕРЕЖА ЗАХИЩЕНА • ПЕРИМЕТР АКТИВНИЙ';

  const currentLoadInfo = getLoadLevel(currentMbps);
  const peakMbps = Math.max(...trafficHistory).toFixed(2);
  const isOwner = currentUser?.role === 'OWNER';

  if (isBooting) {
    return (
      <SafeAreaView style={styles.authContainer}>
        <StatusBar barStyle="light-content" backgroundColor="#060B14" />
        <ActivityIndicator size="large" color="#22D3EE" />
      </SafeAreaView>
    );
  }

  if (!storedAuth) {
    return (
      <SafeAreaView style={styles.authContainer}>
        <StatusBar barStyle="light-content" backgroundColor="#060B14" />
        <View style={styles.authCard}>
          <Text style={styles.authKicker}>DAZH806 SECURE • PROVISIONING</Text>
          <Text style={styles.authTitle}>Первинна активація шлюзу</Text>
          <Text style={styles.authSub}>
            Задайте 6-значні PIN-коди для ролей RBAC. Вони захищаються через KDF ({KDF_ITERATIONS} раундів SHA-256 із сіллю) та зберігаються у Keystore/Keychain.
          </Text>

          {storageWarning ? (
            <View style={styles.storageWarnBox}>
              <Text style={styles.storageWarnText}>
                ⚠ Апаратний Keystore недоступний — використовується тимчасове сховище RAM.
              </Text>
            </View>
          ) : null}

          <Text style={styles.fieldLabel}>PIN Власника (Owner — 6 цифр, повний доступ):</Text>
          <TextInput
            style={[styles.input, styles.pinInput]}
            placeholder="••••••"
            placeholderTextColor="#475569"
            keyboardType="number-pad"
            secureTextEntry
            maxLength={6}
            value={setupOwnerPin}
            onChangeText={(txt) => {
              setSetupOwnerPin(txt.replace(/[^0-9]/g, ''));
              setSetupError('');
            }}
          />

          <Text style={styles.fieldLabel}>PIN Оператора (HoReCa — 6 цифр, обмежені права):</Text>
          <TextInput
            style={[styles.input, styles.pinInput]}
            placeholder="••••••"
            placeholderTextColor="#475569"
            keyboardType="number-pad"
            secureTextEntry
            maxLength={6}
            value={setupOperatorPin}
            onChangeText={(txt) => {
              setSetupOperatorPin(txt.replace(/[^0-9]/g, ''));
              setSetupError('');
            }}
          />

          {setupError ? <Text style={styles.errorText}>{setupError}</Text> : null}

          <TouchableOpacity style={styles.loginBtn} onPress={handleProvisioning}>
            <Text style={styles.loginBtnText}>Активувати та зберегти в Keystore</Text>
          </TouchableOpacity>
        </View>
      </SafeAreaView>
    );
  }

  if (!currentUser) {
    return (
      <SafeAreaView style={styles.authContainer}>
        <StatusBar barStyle="light-content" backgroundColor="#060B14" />
        <View style={styles.authCard}>
          <Text style={styles.authKicker}>DAZH806 SECURE • ZERO TRUST</Text>
          <Text style={styles.authTitle}>Автентифікація доступу</Text>
          <Text style={styles.authSub}>
            Введіть 6-значний PIN-код шлюзу. Блокування Brute-force зберігається в захищеному сховищі й захищене від відкату годинника.
          </Text>

          {storageWarning ? (
            <View style={styles.storageWarnBox}>
              <Text style={styles.storageWarnText}>
                ⚠ Апаратний Keystore недоступний — активний резервний режим RAM.
              </Text>
            </View>
          ) : null}

          <TextInput
            style={[styles.input, styles.pinInput]}
            placeholder="••••••"
            placeholderTextColor="#475569"
            keyboardType="number-pad"
            secureTextEntry
            maxLength={6}
            editable={lockoutSeconds === 0}
            value={pinInput}
            onChangeText={(txt) => {
              setPinInput(txt.replace(/[^0-9]/g, ''));
              setAuthError('');
            }}
          />

          {authError ? <Text style={styles.errorText}>{authError}</Text> : null}

          <TouchableOpacity
            disabled={lockoutSeconds > 0}
            style={[styles.loginBtn, lockoutSeconds > 0 && { opacity: 0.45 }]}
            onPress={handleLogin}
          >
            <Text style={styles.loginBtnText}>
              {lockoutSeconds > 0 ? `Заблоковано (${lockoutSeconds} с)` : 'Увійти в систему'}
            </Text>
          </TouchableOpacity>

          <View style={styles.demoHintBox}>
            <Text style={styles.demoHintTitle}>Захист облікових даних:</Text>
            <Text style={styles.demoHintText}>• 6-значний PIN + KDF ({KDF_ITERATIONS} раундів SHA-256 + сіль)</Text>
            <Text style={styles.demoHintText}>• Порівняння хешів за сталий час (Constant-Time)</Text>
          </View>
        </View>
      </SafeAreaView>
    );
  }

  return (
    <SafeAreaView style={styles.safeArea} onTouchStart={resetIdleTimer}>
      <StatusBar barStyle="light-content" backgroundColor="#060B14" />

      <View style={styles.header}>
        <View>
          <Text style={styles.headerTitle}>DAZH806 Secure</Text>
          <Text style={styles.headerSub}>Роль: {currentUser.label} • ⏱ {idleSecondsLeft}с</Text>
        </View>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
          <View style={styles.badgeMono}>
            <Text style={styles.badgeMonoText}>{currentUser.role}</Text>
          </View>
          <TouchableOpacity style={styles.logoutBtn} onPress={handleLogout}>
            <Text style={styles.logoutBtnText}>Вийти</Text>
          </TouchableOpacity>
        </View>
      </View>

      {storageWarning ? (
        <View style={styles.topStorageBanner}>
          <Text style={styles.storageWarnText}>
            ⚠ Keystore недоступний — дані сесії зберігаються тимчасово в RAM
          </Text>
        </View>
      ) : null}

      <ScrollView contentContainerStyle={styles.scrollContent} showsVerticalScrollIndicator={false}>
        {activeTab === 'monitor' ? (
          <>
            <View style={styles.oledOuter}>
              <View style={styles.oledMetaRow}>
                <Text style={styles.oledMetaText}>OLED 1.3" • I2C (0x3C)</Text>
                <Text style={styles.oledMetaText}>128×64 SSD1306</Text>
              </View>
              <View style={styles.oledScreen}>
                <View style={styles.oledRowBorder}>
                  <Text style={styles.oledBrand}>DAZH806</Text>
                  <Text style={[styles.oledStatusText, { color: statusColor }]}>{oledStatus}</Text>
                </View>
                <View style={styles.oledRow}>
                  <Text style={styles.oledDim}>SUBNET: 192.168.4.1</Text>
                  <Text style={styles.oledBright}>Clients: {activeDevices.length}/15</Text>
                </View>
                <View style={styles.oledRow}>
                  <Text style={styles.oledCyan}>
                    WAN: {currentMbps.toFixed(2)} Mb/s ({currentPps} PPS)
                  </Text>
                  <Text style={[styles.oledBright, { color: statusColor }]}>
                    {killSwitch ? 'PHY:HALT' : dnsSinkholeEnabled ? 'DNS:ON' : 'DNS:OFF'}
                  </Text>
                </View>
              </View>
            </View>

            <View style={[styles.card, { borderColor: statusColor + '55' }]}>
              <Text style={styles.sectionKicker}>СТАН ПЕРИМЕТРА</Text>
              <Text style={[styles.statusHeadline, { color: statusColor }]}>{statusHeadline}</Text>
              <Text style={styles.statusSub}>
                Фільтрація RFC 1918 активна • DNS Sinkhole: {dnsSinkholeEnabled ? 'УВІМК.' : 'ВИМК.'}
              </Text>

              <View style={styles.metricsGrid}>
                <View style={styles.metricBox}>
                  <Text style={styles.metricVal}>{activeDevices.length} / 15</Text>
                  <Text style={styles.metricLbl}>Активні IoT</Text>
                </View>
                <View style={styles.metricBox}>
                  <Text style={[styles.metricVal, { color: '#FBBF24' }]}>{blockedCount}</Text>
                  <Text style={styles.metricLbl}>Заблоковано</Text>
                </View>
                <View style={styles.metricBox}>
                  <Text style={[styles.metricVal, { color: currentLoadInfo.color }]}>
                    {currentMbps.toFixed(2)}
                  </Text>
                  <Text style={styles.metricLbl}>Мбіт/с ({currentPps} PPS)</Text>
                </View>
              </View>

              <TouchableOpacity style={styles.demoAttackBtn} onPress={() => simulateAttack()}>
                <Text style={styles.demoAttackBtnText}>⚠ Симулювати атаку IoT (Демо)</Text>
              </TouchableOpacity>
            </View>

            <View style={styles.sectionHeaderRow}>
              <Text style={styles.sectionTitle}>ПРИСТРОЇ У ПІДМЕРЕЖІ ({devices.length})</Text>
              <TouchableOpacity
                style={styles.addBtn}
                onPress={() => {
                  if (killSwitch) {
                    showBanner('Вимкніть KILL SWITCH перед підключенням', 'danger');
                    return;
                  }
                  setAddModalVisible(true);
                }}
              >
                <Text style={styles.addBtnText}>+ Підключити</Text>
              </TouchableOpacity>
            </View>

            {devices.length === 0 ? (
              <View style={styles.emptyCard}>
                <Text style={styles.emptyTitle}>Жоден пристрій не підключений</Text>
                <Text style={styles.emptySub}>
                  Натисніть «+ Підключити», щоб зімітувати підключення розумного гаджета до мережі
                  DAZH806_IoT_Quarantine.
                </Text>
              </View>
            ) : (
              devices.map((dev) => {
                const isIso = dev.isolated || killSwitch;
                const isVuln = dev.status === 'vulnerable' && !isIso;
                return (
                  <View
                    key={dev.id}
                    style={[
                      styles.deviceCard,
                      isVuln && { borderColor: '#F59E0B88', backgroundColor: '#2A1D0E' },
                      isIso && { opacity: 0.7 },
                    ]}
                  >
                    <View style={styles.deviceTopRow}>
                      <View style={{ flex: 1, paddingRight: 8 }}>
                        <Text style={styles.deviceName}>{dev.name}</Text>
                        <Text style={styles.deviceMeta}>
                          {dev.ip} • {dev.mac}
                        </Text>
                        <Text
                          style={[
                            styles.deviceBadge,
                            { color: isIso ? '#94A3B8' : isVuln ? '#FBBF24' : '#34D399' },
                          ]}
                        >
                          {isIso ? '● У карантині' : isVuln ? '⚠ Аномалія трафіку' : '● Захищений'}
                        </Text>
                      </View>

                      <View style={{ alignItems: 'center' }}>
                        <Switch
                          value={dev.isolated}
                          disabled={killSwitch}
                          onValueChange={() => toggleIsolation(dev.id)}
                          trackColor={{ false: '#334155', true: '#E11D48' }}
                          thumbColor="#FFFFFF"
                        />
                        <Text style={styles.switchLbl}>{dev.isolated ? 'Ізольовано' : 'Ізолювати'}</Text>
                      </View>
                    </View>

                    <View style={styles.deviceFooter}>
                      <Text style={styles.deviceFlow}>
                        Потік: {isIso ? '0.00' : dev.currentTraffic.toFixed(2)} Мб/с
                      </Text>
                      <View style={{ flexDirection: 'row', gap: 8 }}>
                        <TouchableOpacity
                          disabled={isIso}
                          style={[styles.smallWarnBtn, isIso && { opacity: 0.4 }]}
                          onPress={() => simulateAttack(dev.id)}
                        >
                          <Text style={styles.smallWarnBtnText}>⚡ Атака</Text>
                        </TouchableOpacity>
                        <TouchableOpacity
                          style={[styles.smallDelBtn, !isOwner && { opacity: 0.35 }]}
                          onPress={() => removeDevice(dev.id)}
                        >
                          <Text style={styles.smallDelBtnText}>✕</Text>
                        </TouchableOpacity>
                      </View>
                    </View>
                  </View>
                );
              })
            )}

            <View style={styles.card}>
              <View style={styles.sectionHeaderRow}>
                <Text style={styles.sectionTitle}>ТРАФІК ШЛЮЗУ (REAL-TIME)</Text>
                <Text style={styles.peakText}>Пік: {peakMbps} Мбіт/с</Text>
              </View>

              <View style={styles.loadStatusRow}>
                <Text style={styles.loadStatusLabel}>Поточне навантаження:</Text>
                <View
                  style={[
                    styles.loadStatusPill,
                    {
                      borderColor: currentLoadInfo.color + '66',
                      backgroundColor: currentLoadInfo.color + '18',
                    },
                  ]}
                >
                  <View style={[styles.legendDot, { backgroundColor: currentLoadInfo.color }]} />
                  <Text style={[styles.loadStatusPillText, { color: currentLoadInfo.color }]}>
                    {currentLoadInfo.label} ({currentMbps.toFixed(2)} Мб/с)
                  </Text>
                </View>
              </View>

              <View style={styles.chartBox}>
                {trafficHistory.map((val, idx) => {
                  const heightPct = Math.min(100, Math.max(2, (val / 15) * 100));
                  const barColor =
                    val === 0
                      ? '#1E293B'
                      : killSwitch
                      ? '#FB7185'
                      : getLoadLevel(val).color;
                  return (
                    <View key={idx} style={styles.chartBarWrap}>
                      <View
                        style={[
                          styles.chartBar,
                          {
                            height: `${heightPct}%`,
                            backgroundColor: barColor,
                          },
                        ]}
                      />
                    </View>
                  );
                })}
              </View>

              <View style={styles.chartAxis}>
                <Text style={styles.axisText}>-30с</Text>
                <Text style={styles.axisText}>Шкала: 0–15 Мбіт/с</Text>
                <Text style={styles.axisText}>Зараз</Text>
              </View>

              <View style={styles.legendBox}>
                <Text style={styles.legendTitle}>Рівні навантаження мережі:</Text>
                <View style={styles.legendRow}>
                  <View style={styles.legendItem}>
                    <View style={[styles.legendDot, { backgroundColor: LOAD_LEVELS.normal.color }]} />
                    <View>
                      <Text style={[styles.legendLabel, { color: LOAD_LEVELS.normal.color }]}>
                        {LOAD_LEVELS.normal.label}
                      </Text>
                      <Text style={styles.legendRange}>{LOAD_LEVELS.normal.range}</Text>
                    </View>
                  </View>

                  <View style={styles.legendItem}>
                    <View style={[styles.legendDot, { backgroundColor: LOAD_LEVELS.warning.color }]} />
                    <View>
                      <Text style={[styles.legendLabel, { color: LOAD_LEVELS.warning.color }]}>
                        {LOAD_LEVELS.warning.label}
                      </Text>
                      <Text style={styles.legendRange}>{LOAD_LEVELS.warning.range}</Text>
                    </View>
                  </View>

                  <View style={styles.legendItem}>
                    <View style={[styles.legendDot, { backgroundColor: LOAD_LEVELS.critical.color }]} />
                    <View>
                      <Text style={[styles.legendLabel, { color: LOAD_LEVELS.critical.color }]}>
                        {LOAD_LEVELS.critical.label}
                      </Text>
                      <Text style={styles.legendRange}>{LOAD_LEVELS.critical.range}</Text>
                    </View>
                  </View>
                </View>
              </View>
            </View>

            <View style={styles.card}>
              <View style={styles.sectionHeaderRow}>
                <Text style={styles.sectionTitle}>ЖУРНАЛ ПОДІЙ (NVS)</Text>
                <TouchableOpacity onPress={() => setLogs([])}>
                  <Text style={styles.clearLink}>Очистити</Text>
                </TouchableOpacity>
              </View>
              {logs.length === 0 ? (
                <Text style={styles.emptySub}>Журнал подій порожній</Text>
              ) : (
                logs.slice(0, 8).map((log) => (
                  <View key={log.id} style={styles.logRow}>
                    <Text style={styles.logTime}>{log.time}</Text>
                    <View style={{ flex: 1 }}>
                      <Text
                        style={[
                          styles.logType,
                          {
                            color:
                              log.severity === 'danger'
                                ? '#FB7185'
                                : log.severity === 'warn'
                                ? '#FBBF24'
                                : '#22D3EE',
                          },
                        ]}
                      >
                        [{log.type}]
                      </Text>
                      <Text style={styles.logMsg}>{log.message}</Text>
                    </View>
                  </View>
                ))
              )}
            </View>

            <View style={styles.card}>
              <Text style={[styles.sectionTitle, { marginBottom: 10 }]}>АПАРАТНЕ КЕРУВАННЯ</Text>
              <TouchableOpacity
                style={[
                  styles.killBtn,
                  { backgroundColor: killSwitch ? '#059669' : '#E11D48' },
                ]}
                onPress={toggleKillSwitch}
              >
                <Text style={styles.killBtnText}>
                  {killSwitch ? 'ВІДНОВИТИ РОБОТУ МЕРЕЖІ' : 'KILL SWITCH (ЕКСТРЕНЕ БЛОКУВАННЯ)'}
                </Text>
              </TouchableOpacity>

              <TouchableOpacity
                style={[styles.resetBtn, !isOwner && { opacity: 0.4 }]}
                onPress={() => {
                  if (!isOwner) {
                    pushLog('RBAC DENY', 'Оператор намагався відкрити Factory Reset', 'warn');
                    showBanner('Недостатньо прав (потрібен OWNER)', 'danger');
                    return;
                  }
                  setResetModalVisible(true);
                }}
              >
                <Text style={styles.resetBtnText}>
                  {isOwner ? 'Factory Reset (Очистити NVS)' : '🔒 Factory Reset (Лише Owner)'}
                </Text>
              </TouchableOpacity>
            </View>
          </>
        ) : (
          <>
            <View style={styles.card}>
              <View style={styles.sectionHeaderRow}>
                <View style={{ flex: 1, paddingRight: 10 }}>
                  <Text style={styles.sectionTitle}>DNS SINKHOLE (ЧОРНИЙ СПИСОК)</Text>
                  <Text style={styles.settingSub}>
                    Перехоплення UDP:53 та перенаправлення шкідливих доменів на 0.0.0.0
                  </Text>
                </View>
                <Switch
                  value={dnsSinkholeEnabled}
                  onValueChange={handleToggleDnsSinkhole}
                  trackColor={{ false: '#334155', true: '#10B981' }}
                  thumbColor="#FFFFFF"
                />
              </View>

              <View style={styles.inlineInputRow}>
                <TextInput
                  style={[styles.input, { flex: 1 }]}
                  placeholder="Наприклад: tiktok.com або evil.ru"
                  placeholderTextColor="#64748B"
                  autoCapitalize="none"
                  autoCorrect={false}
                  value={newDomain}
                  onChangeText={(txt) => {
                    setNewDomain(txt);
                    setDomainError('');
                  }}
                />
                <TouchableOpacity
                  style={[styles.addDomainBtn, !isOwner && { opacity: 0.4 }]}
                  onPress={handleAddDomain}
                >
                  <Text style={styles.addDomainBtnText}>+ Додати</Text>
                </TouchableOpacity>
              </View>

              {domainError ? <Text style={[styles.errorText, { marginTop: 6 }]}>{domainError}</Text> : null}

              <View style={styles.domainList}>
                {blockedDomains.length === 0 ? (
                  <Text style={styles.emptySub}>Чорний список порожній</Text>
                ) : (
                  blockedDomains.map((dom) => (
                    <View key={dom} style={styles.domainRow}>
                      <View style={{ flex: 1 }}>
                        <Text style={styles.domainText}>{dom}</Text>
                        <Text style={styles.domainMeta}>→ 0.0.0.0 (Sinkhole)</Text>
                      </View>
                      <View style={{ flexDirection: 'row', gap: 6 }}>
                        <TouchableOpacity
                          style={styles.smallTestBtn}
                          onPress={() => {
                            setTestDomainInput(dom);
                            handleTestDnsLookup(dom);
                          }}
                        >
                          <Text style={styles.smallTestBtnText}>Тест</Text>
                        </TouchableOpacity>
                        <TouchableOpacity
                          style={[styles.smallDelBtn, !isOwner && { opacity: 0.35 }]}
                          onPress={() => handleRemoveDomain(dom)}
                        >
                          <Text style={styles.smallDelBtnText}>✕</Text>
                        </TouchableOpacity>
                      </View>
                    </View>
                  ))
                )}
              </View>

              <View style={styles.dnsTestBox}>
                <Text style={styles.dnsTestTitle}>Перевірка DNS-запиту (Симуляція клієнта IoT):</Text>
                <View style={styles.inlineInputRow}>
                  <TextInput
                    style={[styles.input, { flex: 1 }]}
                    placeholder="Введіть домен для тесту..."
                    placeholderTextColor="#64748B"
                    autoCapitalize="none"
                    autoCorrect={false}
                    value={testDomainInput}
                    onChangeText={setTestDomainInput}
                  />
                  <TouchableOpacity style={styles.testRunBtn} onPress={() => handleTestDnsLookup()}>
                    <Text style={styles.testRunBtnText}>Перевірити</Text>
                  </TouchableOpacity>
                </View>

                {testDnsResult ? (
                  <View
                    style={[
                      styles.dnsResultBox,
                      {
                        borderColor:
                          testDnsResult.tone === 'danger'
                            ? '#FB718566'
                            : testDnsResult.tone === 'warn'
                            ? '#FBBF2466'
                            : '#34D39966',
                      },
                    ]}
                  >
                    <Text style={styles.dnsResultDomain}>{testDnsResult.domain}</Text>
                    <Text
                      style={[
                        styles.dnsResultText,
                        {
                          color:
                            testDnsResult.tone === 'danger'
                              ? '#FB7185'
                              : testDnsResult.tone === 'warn'
                              ? '#FBBF24'
                              : '#34D399',
                        },
                      ]}
                    >
                      {testDnsResult.text}
                    </Text>
                  </View>
                ) : null}
              </View>
            </View>

            <View style={styles.card}>
              <View style={styles.sectionHeaderRow}>
                <Text style={styles.sectionTitle}>RATE LIMITER (ЗАХИСТ ВІД DDOS)</Text>
                <Text style={styles.rateValueBadge}>{rateLimitPps} PPS</Text>
              </View>
              <Text style={styles.settingSub}>
                Максимальна частота пакетів за секунду від одного IoT-пристрою до автоматичного блокування.
              </Text>

              <View style={styles.sliderTrack}>
                <View
                  style={[
                    styles.sliderFill,
                    {
                      width: `${Math.min(100, (rateLimitPps / 1000) * 100)}%`,
                      backgroundColor:
                        rateLimitPps <= 300 ? '#34D399' : rateLimitPps <= 600 ? '#FBBF24' : '#FB7185',
                    },
                  ]}
                />
              </View>

              <View style={styles.stepperRow}>
                <TouchableOpacity
                  style={[styles.stepBtn, !isOwner && { opacity: 0.4 }]}
                  onPress={() => handleChangeRateLimit(rateLimitPps - 50)}
                >
                  <Text style={styles.stepBtnText}>-50 PPS</Text>
                </TouchableOpacity>
                <Text style={styles.stepCenterText}>Поріг: {rateLimitPps} PPS</Text>
                <TouchableOpacity
                  style={[styles.stepBtn, !isOwner && { opacity: 0.4 }]}
                  onPress={() => handleChangeRateLimit(rateLimitPps + 50)}
                >
                  <Text style={styles.stepBtnText}>+50 PPS</Text>
                </TouchableOpacity>
              </View>

              <View style={styles.presetRow}>
                {RATE_LIMIT_PRESETS.map((preset) => (
                  <TouchableOpacity
                    key={preset}
                    style={[
                      styles.presetChip,
                      rateLimitPps === preset && styles.presetChipActive,
                      !isOwner && { opacity: 0.5 },
                    ]}
                    onPress={() => handleChangeRateLimit(preset)}
                  >
                    <Text style={styles.presetChipText}>{preset} PPS</Text>
                  </TouchableOpacity>
                ))}
              </View>
            </View>

            <View style={styles.card}>
              <Text style={[styles.sectionTitle, { marginBottom: 10 }]}>ПАРАМЕТРИ ПІДМЕРЕЖІ ТА ПРОТОКОЛИ</Text>

              <View style={styles.protoRow}>
                <View style={{ flex: 1 }}>
                  <Text style={styles.protoTitle}>Wi-Fi SoftAP (Карантин)</Text>
                  <Text style={styles.protoSub}>192.168.4.0/24 • WPA2/WPA3-Personal (SAE)</Text>
                </View>
                <View style={styles.protoBadgeGreen}>
                  <Text style={styles.protoBadgeGreenText}>ACTIVE</Text>
                </View>
              </View>

              <View style={styles.protoRow}>
                <View style={{ flex: 1 }}>
                  <Text style={styles.protoTitle}>L2 Client Isolation & RFC 1918 Block</Text>
                  <Text style={styles.protoSub}>Заборона обміну між гаджетами та доступу в LAN</Text>
                </View>
                <View style={styles.protoBadgeGreen}>
                  <Text style={styles.protoBadgeGreenText}>LOCKED</Text>
                </View>
              </View>

              <View style={[styles.protoRow, { borderBottomWidth: 0, paddingBottom: 0 }]}>
                <View style={{ flex: 1, paddingRight: 10 }}>
                  <Text style={styles.protoTitle}>mDNS Proxy (HomeKit / Google Home)</Text>
                  <Text style={styles.protoSub}>Ретрансляція UDP:5353 для керування зі смартфона</Text>
                </View>
                <Switch
                  value={mdnsProxyEnabled}
                  onValueChange={handleToggleMdns}
                  trackColor={{ false: '#334155', true: '#10B981' }}
                  thumbColor="#FFFFFF"
                />
              </View>
            </View>

            <View style={styles.card}>
              <View style={styles.sectionHeaderRow}>
                <Text style={styles.sectionTitle}>РЕЖИМ API (DEMO / LIVE ESP32)</Text>
                <View style={styles.protoBadgeGreen}>
                  <Text style={styles.protoBadgeGreenText}>
                    {apiMode === 'live' ? 'LIVE API' : 'DEMO MODE'}
                  </Text>
                </View>
              </View>
              <Text style={styles.settingSub}>
                Перемикач між локальною симуляцією та реальними REST-запитами до ESP32-S3 (із SSRF-фільтром).
              </Text>

              <View style={[styles.presetRow, { marginBottom: 10 }]}>
                <TouchableOpacity
                  style={[
                    styles.presetChip,
                    apiMode === 'demo' && styles.presetChipActive,
                    !isOwner && { opacity: 0.5 },
                  ]}
                  onPress={() => handleSelectApiMode('demo')}
                >
                  <Text style={styles.presetChipText}>🧪 Demo Mode</Text>
                </TouchableOpacity>
                <TouchableOpacity
                  style={[
                    styles.presetChip,
                    apiMode === 'live' && styles.presetChipActive,
                    !isOwner && { opacity: 0.5 },
                  ]}
                  onPress={() => handleSelectApiMode('live')}
                >
                  <Text style={styles.presetChipText}>📡 Live ESP32 API</Text>
                </TouchableOpacity>
              </View>

              <View style={styles.inlineInputRow}>
                <TextInput
                  style={[styles.input, { flex: 1 }]}
                  placeholder="https://192.168.4.1"
                  placeholderTextColor="#64748B"
                  autoCapitalize="none"
                  autoCorrect={false}
                  editable={isOwner}
                  value={gatewayUrl}
                  onChangeText={(txt) => {
                    setGatewayUrl(txt);
                    setGatewayUrlError('');
                  }}
                />
                <TouchableOpacity
                  disabled={isPinging}
                  style={[styles.testRunBtn, isPinging && { opacity: 0.5 }]}
                  onPress={handlePingGateway}
                >
                  <Text style={styles.testRunBtnText}>{isPinging ? '...' : 'Ping API'}</Text>
                </TouchableOpacity>
              </View>

              {gatewayUrlError ? (
                <Text style={[styles.errorText, { marginTop: 6 }]}>{gatewayUrlError}</Text>
              ) : null}

              {apiPingResult ? (
                <View
                  style={[
                    styles.dnsResultBox,
                    {
                      marginTop: 10,
                      borderColor:
                        apiPingResult.tone === 'danger'
                          ? '#FB718566'
                          : apiPingResult.tone === 'warn'
                          ? '#FBBF2466'
                          : '#34D39966',
                    },
                  ]}
                >
                  <Text style={styles.dnsResultDomain}>{apiPingResult.target}</Text>
                  <Text
                    style={[
                      styles.dnsResultText,
                      {
                        color:
                          apiPingResult.tone === 'danger'
                            ? '#FB7185'
                            : apiPingResult.tone === 'warn'
                            ? '#FBBF24'
                            : '#34D399',
                      },
                    ]}
                  >
                    {apiPingResult.text}
                  </Text>
                </View>
              ) : null}
            </View>
          </>
        )}
      </ScrollView>

      <View style={styles.tabBar}>
        <TouchableOpacity
          style={[styles.tabItem, activeTab === 'monitor' && styles.tabItemActive]}
          onPress={() => setActiveTab('monitor')}
        >
          <Text style={[styles.tabText, activeTab === 'monitor' && styles.tabTextActive]}>
            🛡 Монітор
          </Text>
        </TouchableOpacity>
        <TouchableOpacity
          style={[styles.tabItem, activeTab === 'network' && styles.tabItemActive]}
          onPress={() => setActiveTab('network')}
        >
          <Text style={[styles.tabText, activeTab === 'network' && styles.tabTextActive]}>
            ⚙ Мережа / DNS
          </Text>
        </TouchableOpacity>
      </View>

      {bannerMsg && (
        <View style={styles.toast}>
          <Text style={styles.toastText}>{bannerMsg.text}</Text>
        </View>
      )}

      <Modal visible={addModalVisible} transparent animationType="slide">
        <View style={styles.modalBackdrop} onTouchStart={resetIdleTimer}>
          <View style={styles.modalCard}>
            <Text style={styles.modalTitle}>Підключити IoT-пристрій</Text>
            <Text style={styles.modalSub}>Оберіть пресет або введіть назву вручну:</Text>

            <View style={styles.presetRow}>
              {Object.entries(DEVICE_PROFILES).map(([key, prof]) => (
                <TouchableOpacity
                  key={key}
                  style={[styles.presetChip, newType === key && styles.presetChipActive]}
                  onPress={() => {
                    resetIdleTimer();
                    setNewType(key);
                    setNewName(prof.label.replace(/^[^ ]+ /, ''));
                  }}
                >
                  <Text style={styles.presetChipText}>{prof.label}</Text>
                </TouchableOpacity>
              ))}
            </View>

            <TextInput
              style={styles.input}
              placeholder="Наприклад: IP-Камера Кухня"
              placeholderTextColor="#64748B"
              maxLength={40}
              value={newName}
              onChangeText={(txt) => {
                resetIdleTimer();
                setNewName(txt);
                setNewNameError('');
              }}
            />

            {newNameError ? <Text style={styles.errorText}>{newNameError}</Text> : null}

            <View style={styles.modalActions}>
              <TouchableOpacity
                style={styles.modalCancelBtn}
                onPress={() => {
                  resetIdleTimer();
                  setAddModalVisible(false);
                  setNewNameError('');
                }}
              >
                <Text style={styles.modalCancelText}>Скасувати</Text>
              </TouchableOpacity>
              <TouchableOpacity style={styles.modalConfirmBtn} onPress={handleAddDevice}>
                <Text style={styles.modalConfirmText}>Підключити</Text>
              </TouchableOpacity>
            </View>
          </View>
        </View>
      </Modal>

      <Modal visible={resetModalVisible} transparent animationType="fade">
        <View style={styles.modalBackdrop} onTouchStart={resetIdleTimer}>
          <View style={styles.modalCard}>
            <Text style={[styles.modalTitle, { color: '#FB7185' }]}>Factory Reset (NVS Wipe)</Text>
            <Text style={styles.modalSub}>
              Усі підключені пристрої, ключі та журнали подій буде очищено до заводського стану.
            </Text>
            <View style={styles.modalActions}>
              <TouchableOpacity
                style={styles.modalCancelBtn}
                onPress={() => {
                  resetIdleTimer();
                  setResetModalVisible(false);
                }}
              >
                <Text style={styles.modalCancelText}>Скасувати</Text>
              </TouchableOpacity>
              <TouchableOpacity
                style={[styles.modalConfirmBtn, { backgroundColor: '#E11D48' }]}
                onPress={confirmFactoryReset}
              >
                <Text style={styles.modalConfirmText}>Скинути</Text>
              </TouchableOpacity>
            </View>
          </View>
        </View>
      </Modal>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safeArea: {
    flex: 1,
    backgroundColor: '#060B14',
    paddingTop: Platform.OS === 'android' ? StatusBar.currentHeight : 0,
  },
  header: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    paddingHorizontal: 18,
    paddingVertical: 14,
    backgroundColor: '#0B1221',
    borderBottomWidth: 1,
    borderBottomColor: '#1E293B',
  },
  headerTitle: { color: '#F8FAFC', fontSize: 18, fontWeight: '700' },
  headerSub: { color: '#94A3B8', fontSize: 11, marginTop: 2 },
  badgeMono: {
    backgroundColor: '#131E33',
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 10,
    borderWidth: 1,
    borderColor: '#1D2C49',
  },
  badgeMonoText: { color: '#22D3EE', fontSize: 11, fontFamily: Platform.OS === 'ios' ? 'Courier' : 'monospace' },
  scrollContent: { padding: 16, gap: 14, paddingBottom: 40 },
  oledOuter: {
    backgroundColor: '#020617',
    borderRadius: 16,
    padding: 10,
    borderWidth: 1.5,
    borderColor: '#1E293B',
  },
  oledMetaRow: { flexDirection: 'row', justifyContent: 'space-between', marginBottom: 6 },
  oledMetaText: { color: '#64748B', fontSize: 10, fontFamily: Platform.OS === 'ios' ? 'Courier' : 'monospace' },
  oledScreen: {
    backgroundColor: '#03070C',
    borderRadius: 10,
    padding: 10,
    borderWidth: 1,
    borderColor: '#0E7490',
    gap: 5,
  },
  oledRowBorder: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    borderBottomWidth: 1,
    borderBottomColor: '#083344',
    paddingBottom: 4,
  },
  oledRow: { flexDirection: 'row', justifyContent: 'space-between' },
  oledBrand: { color: '#FFFFFF', fontWeight: '700', fontSize: 12, fontFamily: Platform.OS === 'ios' ? 'Courier' : 'monospace' },
  oledStatusText: { fontWeight: '700', fontSize: 12, fontFamily: Platform.OS === 'ios' ? 'Courier' : 'monospace' },
  oledDim: { color: '#94A3B8', fontSize: 11, fontFamily: Platform.OS === 'ios' ? 'Courier' : 'monospace' },
  oledBright: { color: '#F8FAFC', fontSize: 11, fontWeight: '600', fontFamily: Platform.OS === 'ios' ? 'Courier' : 'monospace' },
  oledCyan: { color: '#67E8F9', fontSize: 11, fontFamily: Platform.OS === 'ios' ? 'Courier' : 'monospace' },
  card: {
    backgroundColor: '#0F172A',
    borderRadius: 18,
    padding: 16,
    borderWidth: 1,
    borderColor: '#1E293B',
  },
  sectionKicker: { color: '#94A3B8', fontSize: 10, fontWeight: '700', letterSpacing: 1 },
  statusHeadline: { fontSize: 16, fontWeight: '800', marginTop: 4 },
  statusSub: { color: '#CBD5E1', fontSize: 12, marginTop: 4 },
  metricsGrid: { flexDirection: 'row', gap: 8, marginTop: 14 },
  metricBox: {
    flex: 1,
    backgroundColor: '#0B1221',
    borderRadius: 12,
    padding: 10,
    alignItems: 'center',
    borderWidth: 1,
    borderColor: '#1E293B',
  },
  metricVal: { color: '#FFFFFF', fontSize: 15, fontWeight: '700' },
  metricLbl: { color: '#94A3B8', fontSize: 10, marginTop: 2, textAlign: 'center' },
  demoAttackBtn: {
    marginTop: 12,
    backgroundColor: '#451A03',
    borderWidth: 1,
    borderColor: '#B45309',
    borderRadius: 12,
    paddingVertical: 10,
    alignItems: 'center',
  },
  demoAttackBtnText: { color: '#FCD34D', fontSize: 12, fontWeight: '700' },
  sectionHeaderRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 8,
  },
  sectionTitle: { color: '#94A3B8', fontSize: 11, fontWeight: '700', letterSpacing: 0.8 },
  addBtn: {
    backgroundColor: '#064E3B',
    borderWidth: 1,
    borderColor: '#10B981',
    paddingHorizontal: 12,
    paddingVertical: 6,
    borderRadius: 10,
  },
  addBtnText: { color: '#6EE7B7', fontSize: 12, fontWeight: '700' },
  emptyCard: {
    backgroundColor: '#0B1221',
    borderRadius: 16,
    padding: 20,
    borderWidth: 1,
    borderStyle: 'dashed',
    borderColor: '#334155',
    alignItems: 'center',
  },
  emptyTitle: { color: '#E2E8F0', fontSize: 13, fontWeight: '600', marginBottom: 4 },
  emptySub: { color: '#94A3B8', fontSize: 12, textAlign: 'center', lineHeight: 18 },
  deviceCard: {
    backgroundColor: '#131E33',
    borderRadius: 16,
    padding: 14,
    borderWidth: 1,
    borderColor: '#1D2C49',
    gap: 10,
  },
  deviceTopRow: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' },
  deviceName: { color: '#F8FAFC', fontSize: 14, fontWeight: '700' },
  deviceMeta: { color: '#94A3B8', fontSize: 11, marginTop: 2 },
  deviceBadge: { fontSize: 11, fontWeight: '600', marginTop: 4 },
  switchLbl: { color: '#94A3B8', fontSize: 10, marginTop: 2 },
  deviceFooter: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    borderTopWidth: 1,
    borderTopColor: '#1E293B',
    paddingTop: 8,
  },
  deviceFlow: { color: '#67E8F9', fontSize: 11, fontWeight: '600' },
  smallWarnBtn: {
    backgroundColor: '#451A03',
    borderWidth: 1,
    borderColor: '#B45309',
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 8,
  },
  smallWarnBtnText: { color: '#FCD34D', fontSize: 11, fontWeight: '600' },
  smallDelBtn: {
    backgroundColor: '#1E293B',
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 8,
  },
  smallDelBtnText: { color: '#F43F5E', fontSize: 11, fontWeight: '700' },
  peakText: { color: '#22D3EE', fontSize: 11, fontWeight: '600' },
  loadStatusRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 10,
  },
  loadStatusLabel: { color: '#94A3B8', fontSize: 11 },
  loadStatusPill: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    paddingHorizontal: 10,
    paddingVertical: 4,
    borderRadius: 10,
    borderWidth: 1,
  },
  loadStatusPillText: { fontSize: 11, fontWeight: '700' },
  chartBox: {
    height: 110,
    backgroundColor: '#060B14',
    borderRadius: 12,
    padding: 8,
    flexDirection: 'row',
    alignItems: 'flex-end',
    gap: 3,
    borderWidth: 1,
    borderColor: '#1E293B',
  },
  chartBarWrap: { flex: 1, height: '100%', justifyContent: 'flex-end' },
  chartBar: { width: '100%', borderRadius: 3 },
  chartAxis: { flexDirection: 'row', justifyContent: 'space-between', marginTop: 6 },
  axisText: { color: '#64748B', fontSize: 10 },
  legendBox: {
    marginTop: 12,
    paddingTop: 10,
    borderTopWidth: 1,
    borderTopColor: '#1E293B',
    gap: 8,
  },
  legendTitle: { color: '#94A3B8', fontSize: 10, fontWeight: '600' },
  legendRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    gap: 6,
  },
  legendItem: {
    flex: 1,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    backgroundColor: '#0B1221',
    paddingVertical: 7,
    paddingHorizontal: 8,
    borderRadius: 10,
    borderWidth: 1,
    borderColor: '#1E293B',
  },
  legendDot: {
    width: 8,
    height: 8,
    borderRadius: 4,
  },
  legendLabel: { fontSize: 10, fontWeight: '700' },
  legendRange: { color: '#94A3B8', fontSize: 9, marginTop: 1 },
  clearLink: { color: '#94A3B8', fontSize: 11 },
  logRow: {
    flexDirection: 'row',
    gap: 8,
    paddingVertical: 6,
    borderBottomWidth: 1,
    borderBottomColor: '#1E293B',
  },
  logTime: { color: '#64748B', fontSize: 10, marginTop: 2 },
  logType: { fontSize: 10, fontWeight: '700' },
  logMsg: { color: '#CBD5E1', fontSize: 11, marginTop: 2 },
  killBtn: {
    borderRadius: 14,
    paddingVertical: 14,
    alignItems: 'center',
    marginBottom: 10,
  },
  killBtnText: { color: '#FFFFFF', fontSize: 13, fontWeight: '800', letterSpacing: 0.5 },
  resetBtn: {
    backgroundColor: '#1E293B',
    borderRadius: 12,
    paddingVertical: 11,
    alignItems: 'center',
    borderWidth: 1,
    borderColor: '#334155',
  },
  resetBtnText: { color: '#FDA4AF', fontSize: 12, fontWeight: '600' },
  toast: {
    position: 'absolute',
    bottom: 74,
    left: 16,
    right: 16,
    backgroundColor: '#1E293B',
    borderWidth: 1,
    borderColor: '#38BDF8',
    borderRadius: 12,
    padding: 12,
    alignItems: 'center',
  },
  toastText: { color: '#F8FAFC', fontSize: 12, fontWeight: '600' },
  modalBackdrop: {
    flex: 1,
    backgroundColor: 'rgba(0,0,0,0.75)',
    justifyContent: 'center',
    padding: 20,
  },
  modalCard: {
    backgroundColor: '#0F172A',
    borderRadius: 20,
    padding: 18,
    borderWidth: 1,
    borderColor: '#334155',
    gap: 12,
  },
  modalTitle: { color: '#FFFFFF', fontSize: 16, fontWeight: '700' },
  modalSub: { color: '#94A3B8', fontSize: 12, lineHeight: 18 },
  presetRow: { flexDirection: 'row', flexWrap: 'wrap', gap: 6 },
  presetChip: {
    backgroundColor: '#1E293B',
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 10,
    borderWidth: 1,
    borderColor: '#334155',
  },
  presetChipActive: { borderColor: '#10B981', backgroundColor: '#064E3B' },
  presetChipText: { color: '#E2E8F0', fontSize: 12 },
  input: {
    backgroundColor: '#060B14',
    borderWidth: 1,
    borderColor: '#334155',
    borderRadius: 12,
    paddingHorizontal: 12,
    paddingVertical: 10,
    color: '#FFFFFF',
    fontSize: 13,
  },
  modalActions: { flexDirection: 'row', gap: 10, marginTop: 4 },
  modalCancelBtn: {
    flex: 1,
    backgroundColor: '#1E293B',
    paddingVertical: 11,
    borderRadius: 12,
    alignItems: 'center',
  },
  modalCancelText: { color: '#CBD5E1', fontSize: 13, fontWeight: '600' },
  modalConfirmBtn: {
    flex: 1,
    backgroundColor: '#059669',
    paddingVertical: 11,
    borderRadius: 12,
    alignItems: 'center',
  },
  modalConfirmText: { color: '#FFFFFF', fontSize: 13, fontWeight: '700' },
  authContainer: {
    flex: 1,
    backgroundColor: '#060B14',
    justifyContent: 'center',
    padding: 20,
  },
  authCard: {
    backgroundColor: '#0F172A',
    borderRadius: 22,
    padding: 22,
    borderWidth: 1,
    borderColor: '#1E293B',
    gap: 12,
  },
  authKicker: { color: '#22D3EE', fontSize: 11, fontWeight: '700', letterSpacing: 1 },
  authTitle: { color: '#F8FAFC', fontSize: 20, fontWeight: '800' },
  authSub: { color: '#94A3B8', fontSize: 12, lineHeight: 18 },
  pinInput: { textAlign: 'center', fontSize: 22, letterSpacing: 10, paddingVertical: 12 },
  loginBtn: {
    backgroundColor: '#059669',
    borderRadius: 12,
    paddingVertical: 13,
    alignItems: 'center',
  },
  loginBtnText: { color: '#FFFFFF', fontSize: 14, fontWeight: '700' },
  errorText: { color: '#FB7185', fontSize: 12, fontWeight: '600' },
  demoHintBox: {
    marginTop: 4,
    backgroundColor: '#060B14',
    borderRadius: 12,
    padding: 12,
    borderWidth: 1,
    borderColor: '#1E293B',
    gap: 3,
  },
  demoHintTitle: { color: '#CBD5E1', fontSize: 11, fontWeight: '700', marginBottom: 2 },
  demoHintText: { color: '#94A3B8', fontSize: 11 },
  logoutBtn: {
    backgroundColor: '#1E293B',
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 10,
    borderWidth: 1,
    borderColor: '#334155',
  },
  logoutBtnText: { color: '#FDA4AF', fontSize: 11, fontWeight: '600' },
  fieldLabel: { color: '#CBD5E1', fontSize: 11, fontWeight: '600', marginTop: 2 },
  tabBar: {
    flexDirection: 'row',
    backgroundColor: '#0B1221',
    borderTopWidth: 1,
    borderTopColor: '#1E293B',
    paddingHorizontal: 12,
    paddingVertical: 8,
    gap: 8,
  },
  tabItem: {
    flex: 1,
    paddingVertical: 10,
    borderRadius: 12,
    alignItems: 'center',
    backgroundColor: '#0F172A',
    borderWidth: 1,
    borderColor: '#1E293B',
  },
  tabItemActive: {
    backgroundColor: '#064E3B',
    borderColor: '#10B981',
  },
  tabText: { color: '#94A3B8', fontSize: 12, fontWeight: '700' },
  tabTextActive: { color: '#6EE7B7' },
  settingSub: { color: '#94A3B8', fontSize: 11, lineHeight: 16, marginBottom: 10 },
  inlineInputRow: { flexDirection: 'row', gap: 8, alignItems: 'center' },
  addDomainBtn: {
    backgroundColor: '#059669',
    paddingHorizontal: 14,
    paddingVertical: 11,
    borderRadius: 12,
  },
  addDomainBtnText: { color: '#FFFFFF', fontSize: 12, fontWeight: '700' },
  domainList: { marginTop: 12, gap: 8 },
  domainRow: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    backgroundColor: '#0B1221',
    borderRadius: 12,
    paddingHorizontal: 12,
    paddingVertical: 9,
    borderWidth: 1,
    borderColor: '#1E293B',
  },
  domainText: { color: '#F8FAFC', fontSize: 12, fontWeight: '600' },
  domainMeta: { color: '#FB7185', fontSize: 10, marginTop: 2 },
  smallTestBtn: {
    backgroundColor: '#0E7490',
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 8,
  },
  smallTestBtnText: { color: '#ECFEFF', fontSize: 11, fontWeight: '600' },
  dnsTestBox: {
    marginTop: 14,
    paddingTop: 12,
    borderTopWidth: 1,
    borderTopColor: '#1E293B',
    gap: 8,
  },
  dnsTestTitle: { color: '#CBD5E1', fontSize: 11, fontWeight: '600' },
  testRunBtn: {
    backgroundColor: '#1D4ED8',
    paddingHorizontal: 12,
    paddingVertical: 11,
    borderRadius: 12,
  },
  testRunBtnText: { color: '#FFFFFF', fontSize: 12, fontWeight: '700' },
  dnsResultBox: {
    backgroundColor: '#060B14',
    borderRadius: 12,
    padding: 10,
    borderWidth: 1,
    gap: 2,
  },
  dnsResultDomain: { color: '#CBD5E1', fontSize: 11, fontWeight: '700' },
  dnsResultText: { fontSize: 11, fontWeight: '600' },
  rateValueBadge: {
    color: '#22D3EE',
    fontSize: 13,
    fontWeight: '800',
  },
  sliderTrack: {
    height: 10,
    backgroundColor: '#060B14',
    borderRadius: 6,
    overflow: 'hidden',
    borderWidth: 1,
    borderColor: '#1E293B',
    marginBottom: 10,
  },
  sliderFill: { height: '100%', borderRadius: 6 },
  stepperRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 10,
  },
  stepBtn: {
    backgroundColor: '#1E293B',
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 10,
    borderWidth: 1,
    borderColor: '#334155',
  },
  stepBtnText: { color: '#E2E8F0', fontSize: 12, fontWeight: '700' },
  stepCenterText: { color: '#F8FAFC', fontSize: 12, fontWeight: '700' },
  protoRow: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    paddingVertical: 10,
    borderBottomWidth: 1,
    borderBottomColor: '#1E293B',
  },
  protoTitle: { color: '#F8FAFC', fontSize: 12, fontWeight: '700' },
  protoSub: { color: '#94A3B8', fontSize: 10, marginTop: 2 },
  protoBadgeGreen: {
    backgroundColor: '#064E3B',
    borderWidth: 1,
    borderColor: '#10B981',
    paddingHorizontal: 8,
    paddingVertical: 4,
    borderRadius: 8,
  },
  protoBadgeGreenText: { color: '#6EE7B7', fontSize: 10, fontWeight: '700' },
  storageWarnBox: {
    backgroundColor: '#451A03',
    borderWidth: 1,
    borderColor: '#B45309',
    borderRadius: 10,
    padding: 10,
  },
  topStorageBanner: {
    backgroundColor: '#451A03',
    borderBottomWidth: 1,
    borderBottomColor: '#B45309',
    paddingVertical: 6,
    paddingHorizontal: 14,
    alignItems: 'center',
  },
  storageWarnText: {
    color: '#FCD34D',
    fontSize: 11,
    fontWeight: '600',
    textAlign: 'center',
  },
});