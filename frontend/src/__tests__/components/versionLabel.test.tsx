import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync } from 'fs';
import { resolve } from 'path';

// The sidebar version must come from the build, never a hand-typed number (it said 6.0.1 on a 6.1.0 rc.59 deployment).
describe('interface version label', () => {
  const layout = readFileSync(resolve(__dirname, '../../components/Layout.tsx'), 'utf8');
  it('reads the version from the build', () => {
    expect(layout).toMatch(/import\.meta\.env\.VITE_SF_VERSION/);
    expect(layout).not.toMatch(/APP_VERSION\s*=\s*'\d+\.\d+\.\d+'/);
  });
  // Needs the whole repository (the deploy folder sits next to the frontend); skipped when only frontend/ is present
  const dockerfile = resolve(__dirname, '../../../../deploy/docker/Dockerfile.frontend');
  it.skipIf(!existsSync(dockerfile))('the frontend image passes the release tag in', () => {
    const docker = readFileSync(dockerfile, 'utf8');
    const publish = readFileSync(resolve(__dirname, '../../../../deploy/publish.sh'), 'utf8');
    expect(docker).toMatch(/ENV VITE_SF_VERSION=\$SF_VERSION/);
    expect(publish).toMatch(/--build-arg "SF_VERSION=\$\{TAG\}"/);
  });
});
