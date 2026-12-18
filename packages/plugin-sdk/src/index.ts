export {
  CURRENT_MANIFEST_VERSION,
  PERMISSIONS,
  parseManifest,
  pluginActionSchema,
  pluginManifestSchema,
  type ManifestResult,
  type PluginAction,
  type PluginManifest,
} from './manifest.js';
export { checkCapabilityReferences } from './capabilities.js';
export { manifestJsonSchema } from './json-schema.js';
export {
  inputFieldSchema,
  inputSchema,
  type InputField,
  type InputSchema,
} from './input-schema.js';
export { ICONS, uiSchema, viewSchema, type PluginUi, type PluginView } from './ui.js';
