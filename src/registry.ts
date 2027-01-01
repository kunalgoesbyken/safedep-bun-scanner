const NPM_REGISTRY_HOST = "registry.npmjs.org";

export const isPublicNpm = ({ tarball }: Bun.Security.Package): boolean =>
  URL.parse(tarball)?.hostname === NPM_REGISTRY_HOST;
