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
import * as SecureStore from 'expo-secure-store';
import * as Crypto from 'expo-crypto';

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
  const prefixes = ['A4:CF:12', '24:6F:28', '5C:CF:7F', '84:CC:A8', 'DC:4F:22'];
  const prefix = prefixes[Math.floor(Math.random() * prefixes.length)];
  const hex = () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0').toUpperCase();
  return `${prefix}:${hex()}:${hex()}:${hex()}`;
};

const STORE_AUTH_KEY = 'dazh806_auth_v1';
const STORE_LOCKOUT_KEY = 'dazh806_lockout_v1';
const SESSION_IDLE_TIMEOUT_SEC = 60;
const WEAK_PINS = new Set(['0000', '1111', '2222', '1234', '4321', '9999']);

const bytesToHex = (bytes) =>
  Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

const hashPinSha256 = async (pin, salt) => {
  return await Crypto.digestStringAsync(
    Crypto.CryptoDigestAlgorithm.SHA256,
    `${salt}:${String(pin)}`
  );
};

const safeStoreGet = async (key) => {
  try {
    const raw = await SecureStore.getItemAsync(key);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
};

const safeStoreSet = async (key, value) => {
  try {
    await SecureStore.setItemAsync(key, JSON.stringify(value));
  } catch {
    return;
  }
};

const safeStoreDelete = async (key) => {
  try {
    await SecureStore.deleteItemAsync(key);
  } catch {
    return;
  }
};

const SAFE_DEVICE_NAME_REGEX = /^[a-zA-Zа-яА-ЯіІїЇєЄґҐ0-9\s\-_()]{2,32}$/;
const INJECTION_PATTERN = /(<|>|script|select|drop|;|'|\"|\.\.\/)/i;

export default function App() {
  const [isBooting, setIsBooting] = useState(true);
  const [storedAuth, setStoredAuth] = useState(null);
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

  useEffect(() => {
    let mounted = true;
    (async () => {
      const savedAuth = await safeStoreGet(STORE_AUTH_KEY);
      const savedLock = await safeStoreGet(STORE_LOCKOUT_KEY);

      if (!mounted) return;
      if (savedAuth?.ownerHash && savedAuth?.salt) {
        setStoredAuth(savedAuth);
      }
      if (savedLock) {
        const now = Date.now();
        if (savedLock.lockoutUntil && savedLock.lockoutUntil > now) {
          const remaining = Math.ceil((savedLock.lockoutUntil - now) / 1000);
          setLockoutSeconds(remaining);
          setAuthError(`Вхід заблоковано після попередніх спроб (${remaining} с)`);
        } else if (savedLock.failedAttempts) {
          setFailedAttempts(savedLock.failedAttempts);
        }
      }
      setIsBooting(false);
    })();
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

    if (!/^\d{4}$/.test(owner) || !/^\d{4}$/.test(operator)) {
      setSetupError('Обидва PIN-коди мають складатися рівно з 4 цифр');
      return;
    }
    if (WEAK_PINS.has(owner) || WEAK_PINS.has(operator)) {
      setSetupError('Занадто слабкий PIN-код (заборонено 0000, 1234, 1111 тощо)');
      return;
    }
    if (owner === operator) {
      setSetupError('PIN-коди Власника та Оператора мають відрізнятися');
      return;
    }

    const randomBytes = await Crypto.getRandomBytesAsync(16);
    const salt = bytesToHex(randomBytes);
    const ownerHash = await hashPinSha256(owner, salt);
    const operatorHash = await hashPinSha256(operator, salt);

    const authPayload = { salt, ownerHash, operatorHash };
    await safeStoreSet(STORE_AUTH_KEY, authPayload);
    setStoredAuth(authPayload);
    setSetupOwnerPin('');
    setSetupOperatorPin('');
    setSetupError('');
    pushLog('PROVISIONING', 'Згенеровано сіль TRNG та збережено SHA-256 хеші у SecureStore', 'info');
  };

  const handleLogin = async () => {
    if (lockoutSeconds > 0 || !storedAuth) return;
    const cleaned = pinInput.trim();
    if (!/^\d{4}$/.test(cleaned)) {
      setAuthError('PIN-код має складатися рівно з 4 цифр');
      return;
    }

    const candidateHash = await hashPinSha256(cleaned, storedAuth.salt);
    let matched = null;
    if (candidateHash === storedAuth.ownerHash) {
      matched = { role: 'OWNER', label: 'Власник (Owner)' };
    } else if (candidateHash === storedAuth.operatorHash) {
      matched = { role: 'OPERATOR', label: 'Оператор (HoReCa)' };
    }

    if (matched) {
      setCurrentUser(matched);
      setIdleSecondsLeft(SESSION_IDLE_TIMEOUT_SEC);
      setPinInput('');
      setFailedAttempts(0);
      setAuthError('');
      await safeStoreDelete(STORE_LOCKOUT_KEY);
      pushLog('AUTH OK', `Успішний вхід: ${matched.label} (SHA-256 + RBAC)`, 'info');
      showBanner(`Вітаємо! Роль: ${matched.label}`, 'success');
    } else {
      const nextFails = failedAttempts + 1;
      setPinInput('');
      if (nextFails >= 5) {
        const lockoutUntil = Date.now() + 60 * 1000;
        setLockoutSeconds(60);
        setFailedAttempts(0);
        await safeStoreSet(STORE_LOCKOUT_KEY, { failedAttempts: 0, lockoutUntil });
        setAuthError('Перевищено ліміт спроб! Вхід заблоковано на 60 с (збережено в Keystore).');
        pushLog('BRUTE-FORCE', '5 невдалих спроб — персистентне блокування (60 с)', 'danger');
      } else {
        setFailedAttempts(nextFails);
        await safeStoreSet(STORE_LOCKOUT_KEY, { failedAttempts: nextFails, lockoutUntil: 0 });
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
      setBlockedCount((c) => c + 2);
      setTrafficHistory((h) => [...h.slice(1), 12.6]);
      pushLog('RATE LIMIT', `Сплеск 1420 PPS від «${testCam.name}» — застосовано обмеження`, 'danger');
      pushLog('DNS SINKHOLE', `Заблоковано запит ${testCam.ip} → c2-botnet.ru (0.0.0.0)`, 'warn');
      showBanner('⚠ Виявлено атаку з тестової IP-камери!', 'danger');
      return;
    }

    const targetId = deviceId || devices.find((d) => !d.isolated)?.id || devices[0]?.id;
    if (!targetId) return;

    setDevices((prev) =>
      prev.map((d) => {
        if (d.id !== targetId) return d;
        pushLog('RATE LIMIT', `Сплеск 1420 PPS від «${d.name}» (${d.mac}) — обмежено`, 'danger');
        pushLog('DNS SINKHOLE', `Заблоковано запит ${d.ip} → c2-botnet.ru (0.0.0.0)`, 'warn');
        showBanner(`⚠ Атака з «${d.name}» заблокована!`, 'danger');
        return { ...d, isolated: false, status: 'vulnerable', baseTraffic: 12.4, currentTraffic: 12.4 };
      })
    );
    setAnomaly(true);
    setBlockedCount((c) => c + 2);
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
            Задайте 4-значні PIN-коди для ролей RBAC. Вони хешуються через SHA-256 із випадковою сіллю та зберігаються у Keystore/Keychain.
          </Text>

          <Text style={styles.fieldLabel}>PIN Власника (Owner — повний доступ):</Text>
          <TextInput
            style={[styles.input, styles.pinInput]}
            placeholder="••••"
            placeholderTextColor="#475569"
            keyboardType="number-pad"
            secureTextEntry
            maxLength={4}
            value={setupOwnerPin}
            onChangeText={(txt) => {
              setSetupOwnerPin(txt.replace(/[^0-9]/g, ''));
              setSetupError('');
            }}
          />

          <Text style={styles.fieldLabel}>PIN Оператора (HoReCa — обмежені права):</Text>
          <TextInput
            style={[styles.input, styles.pinInput]}
            placeholder="••••"
            placeholderTextColor="#475569"
            keyboardType="number-pad"
            secureTextEntry
            maxLength={4}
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
            Введіть 4-значний PIN-код шлюзу. Блокування Brute-force зберігається в захищеному сховищі й не скидається при перезапуску.
          </Text>

          <TextInput
            style={[styles.input, styles.pinInput]}
            placeholder="••••"
            placeholderTextColor="#475569"
            keyboardType="number-pad"
            secureTextEntry
            maxLength={4}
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
            <Text style={styles.demoHintText}>• Жодних захардкоджених паролів у вихідному коді</Text>
            <Text style={styles.demoHintText}>• Перевірка SHA-256 + сіль у Keystore / Keychain</Text>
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

      <ScrollView contentContainerStyle={styles.scrollContent} showsVerticalScrollIndicator={false}>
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
                {killSwitch ? 'PHY:HALT' : 'DNS:ON'}
              </Text>
            </View>
          </View>
        </View>

        <View style={[styles.card, { borderColor: statusColor + '55' }]}>
          <Text style={styles.sectionKicker}>СТАН ПЕРИМЕТРА</Text>
          <Text style={[styles.statusHeadline, { color: statusColor }]}>{statusHeadline}</Text>
          <Text style={styles.statusSub}>Фільтрація RFC 1918 та DNS Sinkhole активні</Text>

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
      </ScrollView>

      {bannerMsg && (
        <View style={styles.toast}>
          <Text style={styles.toastText}>{bannerMsg.text}</Text>
        </View>
      )}

      <Modal visible={addModalVisible} transparent animationType="slide">
        <View style={styles.modalBackdrop}>
          <View style={styles.modalCard}>
            <Text style={styles.modalTitle}>Підключити IoT-пристрій</Text>
            <Text style={styles.modalSub}>Оберіть пресет або введіть назву вручну:</Text>

            <View style={styles.presetRow}>
              {Object.entries(DEVICE_PROFILES).map(([key, prof]) => (
                <TouchableOpacity
                  key={key}
                  style={[styles.presetChip, newType === key && styles.presetChipActive]}
                  onPress={() => {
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
                setNewName(txt);
                setNewNameError('');
              }}
            />

            {newNameError ? <Text style={styles.errorText}>{newNameError}</Text> : null}

            <View style={styles.modalActions}>
              <TouchableOpacity
                style={styles.modalCancelBtn}
                onPress={() => {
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
        <View style={styles.modalBackdrop}>
          <View style={styles.modalCard}>
            <Text style={[styles.modalTitle, { color: '#FB7185' }]}>Factory Reset (NVS Wipe)</Text>
            <Text style={styles.modalSub}>
              Усі підключені пристрої, ключі та журнали подій буде очищено до заводського стану.
            </Text>
            <View style={styles.modalActions}>
              <TouchableOpacity
                style={styles.modalCancelBtn}
                onPress={() => setResetModalVisible(false)}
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
    bottom: 20,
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
});