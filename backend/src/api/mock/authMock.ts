import { AuthResponse, UserProfile } from '../endpoints';

export const DEMO_USER: UserProfile = {
  id: 'usr_demo_882194',
  email: 'security.analyst@cyberguard.io',
  name: 'Alex Rivera',
  role: 'Senior Cyber Analyst',
  avatarUrl: 'https://images.unsplash.com/photo-1534528741775-53994a69daeb?auto=format&fit=crop&q=80&w=256',
  createdAt: '2026-01-15T09:00:00Z',
};

export const DEMO_TOKEN = 'cg_token_demo_9a4f7831b0e24ecba6001';

const STORAGE_USERS_KEY = 'cyberguard_registered_users';

interface StoredUserAccount {
  user: UserProfile;
  passwordHash: string;
}

function getStoredUsers(): Record<string, StoredUserAccount> {
  try {
    const raw = localStorage.getItem(STORAGE_USERS_KEY);
    if (raw) return JSON.parse(raw);
  } catch (e) {
    console.error('Failed to parse stored users', e);
  }
  return {
    [DEMO_USER.email]: {
      user: DEMO_USER,
      passwordHash: 'CyberGuard!2026',
    },
  };
}

export function mockLogin(email: string, password: string): AuthResponse {
  const users = getStoredUsers();
  const account = users[email.toLowerCase().trim()];

  if (email.toLowerCase().trim() === 'demo@cyberguard.io' || email.toLowerCase().trim() === DEMO_USER.email.toLowerCase()) {
    return {
      token: DEMO_TOKEN,
      user: DEMO_USER,
    };
  }

  if (!account || account.passwordHash !== password) {
    throw new Error('Invalid email or password. Use demo account or create a new profile.');
  }

  return {
    token: `cg_token_${account.user.id}_${Date.now()}`,
    user: account.user,
  };
}

export function mockRegister(email: string, password: string, name: string): AuthResponse {
  const users = getStoredUsers();
  const normalized = email.toLowerCase().trim();

  if (users[normalized]) {
    throw new Error('An account with this email address already exists.');
  }

  const newUser: UserProfile = {
    id: `usr_${Math.random().toString(36).substring(2, 9)}`,
    email: normalized,
    name: name || 'Security Explorer',
    role: 'Cyber Hygiene Learner',
    avatarUrl: `https://api.dicebear.com/7.x/identicon/svg?seed=${encodeURIComponent(normalized)}`,
    createdAt: new Date().toISOString(),
  };

  users[normalized] = {
    user: newUser,
    passwordHash: password,
  };

  localStorage.setItem(STORAGE_USERS_KEY, JSON.stringify(users));

  return {
    token: `cg_token_${newUser.id}_${Date.now()}`,
    user: newUser,
  };
}

export function mockGetMe(token: string): UserProfile {
  if (!token) {
    throw new Error('Unauthorized: No authentication token supplied.');
  }

  if (token === DEMO_TOKEN) {
    return DEMO_USER;
  }

  const users = getStoredUsers();
  for (const acc of Object.values(users)) {
    if (token.includes(acc.user.id)) {
      return acc.user;
    }
  }

  return DEMO_USER; // Default fallback to preserve smooth session in mock mode
}
