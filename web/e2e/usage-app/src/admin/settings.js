const yaml = require('js-yaml');

// Only writes YAML; the vulnerable functions are the ones that read it.
exports.exportSettings = (settings) => yaml.dump(settings);

// Named but not imported, so its use cannot be ruled out.
exports.optionalHelpers = ['lodash'];
