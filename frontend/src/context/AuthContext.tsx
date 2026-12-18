import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { apiRequest, getStoredToken, setStoredToken } from '../api/client';
import type { LoginResponse, UserProfile, UserRole } from '../types/api';

interface AuthContextValue {
  user: UserProfile | null;
  loading: boolean;
  securityWarning: string | null;
  login: (username: string, password: string, phishingFlag?: boolean) => Promise<LoginResponse>;
  verifyMfa: (challengeToken: string, code: string) => Promise<LoginResponse>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<void>;
  clearWarning: () => void;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function getDefaultRouteForRole(role: UserRole): string {
  switch (role) {
    case 'admin':
      return '/dashboard/admin';
    case 'doctor':
      return '/dashboard/doctor';
    case 'nurse':
      return '/dashboard/nurse';
    case 'receptionist':
      return '/dashboard/receptionist';
    case 'security_officer':
      return '/security/monitoring';
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [securityWarning, setSecurityWarning] = useState<string | null>(null);

  const refreshUser = useCallback(async () => {
    const token = getStoredToken();
    if (!token) {
      setUser(null);
      setLoading(false);
      return;
    }
    try {
      const me = await apiRequest<UserProfile>('/auth/me');
      setUser(me);
    } catch {
      setStoredToken(null);
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshUser();
  }, [refreshUser]);

  const login = async (username: string, password: string, phishingFlag = false): Promise<LoginResponse> => {
    const res = await apiRequest<LoginResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        username,
        password,
        simulated_phishing_flag: phishingFlag,
      }),
    });
    if (res.security_warning) {
      setSecurityWarning(res.security_warning);
    }
    if (!res.mfa_required && res.access_token && res.user) {
      setStoredToken(res.access_token);
      setUser(res.user);
    }
    return res;
  };

  const verifyMfa = async (challengeToken: string, code: string): Promise<LoginResponse> => {
    const res = await apiRequest<LoginResponse>('/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify({ mfa_challenge_token: challengeToken, code }),
    });
    if (res.access_token && res.user) {
      setStoredToken(res.access_token);
      setUser(res.user);
    }
    return res;
  };

  const logout = async () => {
    try {
      if (getStoredToken()) {
        await apiRequest('/auth/logout', { method: 'POST' });
      }
    } catch {
      // always clear local session state
    } finally {
      setStoredToken(null);
      setUser(null);
      setSecurityWarning(null);
    }
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        securityWarning,
        login,
        verifyMfa,
        logout,
        refreshUser,
        clearWarning: () => setSecurityWarning(null),
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
