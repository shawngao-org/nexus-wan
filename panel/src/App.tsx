import { AuthProvider } from './context/AuthContext';
import { BrandingProvider } from './context/BrandingContext';
import { AppRouter } from './router/AppRouter';

export function App() {
  return (
    <AuthProvider>
      <BrandingProvider>
        <AppRouter />
      </BrandingProvider>
    </AuthProvider>
  );
}
