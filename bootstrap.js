{{flutter_js}}
{{flutter_build_config}}
const mark = (stage) => document.documentElement.setAttribute('data-d1-' + stage.toLowerCase().replaceAll('_','-'), '1');
const classify = (error) => {
  const name = error?.name;
  return ['Error','TypeError','ReferenceError','SyntaxError','SecurityError','NetworkError','AbortError','CompileError','LinkError','RuntimeError'].includes(name) ? name : 'OTHER';
};
const rejected = (stage,error) => document.documentElement.setAttribute('data-d1-engine-failure', stage+':'+classify(error));
// Preserve the exact product Apple WebKit software-rasterizer policy.
// This is the existing reliability fallback, not the performance comparator.
const appleWebKit = navigator.vendor === 'Apple Computer, Inc.' &&
  /AppleWebKit\//.test(navigator.userAgent);
const config = appleWebKit ? {canvasKitForceCpuOnly: true} : {};
document.documentElement.setAttribute('data-d1-renderer',appleWebKit?'CPU':'DEFAULT');
mark('LOADER_START');
try {
  Promise.resolve(_flutter.loader.load({
    config,
    onEntrypointLoaded: async (initializer) => {
      mark('ENTRYPOINT');
      let runner;
      try {
        mark('ENGINE_START');
        runner = await initializer.initializeEngine(config);
        mark('ENGINE_READY');
      } catch(error) { rejected('ENGINE',error); return; }
      try {
        mark('RUNAPP_START'); await runner.runApp(); mark('RUNAPP_RESOLVED');
      } catch(error) { rejected('RUNAPP',error); }
    }
  })).catch(error => rejected('LOADER',error));
} catch(error) { rejected('LOADER',error); }
