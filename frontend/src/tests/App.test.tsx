import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { RiskBadge } from '../components/RiskBadge';
import { AuthProvider } from '../context/AuthContext';
import { ThemeProvider } from '../context/ThemeContext';
import { LoginPage } from '../pages/LoginPage';

describe('HospitalShield Frontend Components', () => {
  it('renders login page with synthetic demo accounts and security notice', () => {
    render(
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter>
            <LoginPage />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    );
    expect(screen.getByText('HospitalShield')).toBeInTheDocument();
    expect(screen.getByText(/Synthetic Prototype Demo Accounts/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Sign In Securely/i })).toBeInTheDocument();
  });

  it('renders RiskBadge for Critical and verified levels', () => {
    render(
      <div>
        <RiskBadge level="Critical" />
        <RiskBadge level="verified" />
      </div>
    );
    expect(screen.getByText('Critical')).toBeInTheDocument();
    expect(screen.getByText('verified')).toBeInTheDocument();
  });
});
