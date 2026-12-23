export {
  CURRENT_MANIFEST_VERSION,
  PERMISSIONS,
  RESOURCE_CATEGORIES,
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
export {
  ICONS,
  logsViewSchema,
  uiSchema,
  viewSchema,
  type PluginUi,
  type PluginView,
} from './ui.js';
