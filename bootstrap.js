{{flutter_js}}
{{flutter_build_config}}
const mark = (stage) => document.documentElement.setAttribute('data-d1-' + stage.toLowerCase().replaceAll('_','-'), '1');
const classify = (error) => {
  const name = error?.name;
  return ['Error','TypeError','ReferenceError','SyntaxError','SecurityError','NetworkError','AbortError','CompileError','LinkError','RuntimeError'].includes(name) ? name : 'OTHER';
};
const rejected = (stage,error) => document.documentElement.setAttribute('data-d1-engine-failure', stage+':'+classify(error));
mark('LOADER_START');
try {
  Promise.resolve(_flutter.loader.load({
    onEntrypointLoaded: async (initializer) => {
      mark('ENTRYPOINT');
      let runner;
      try {
        mark('ENGINE_START');
        runner = await initializer.initializeEngine();
        mark('ENGINE_READY');
      } catch(error) { rejected('ENGINE',error); return; }
      try {
        mark('RUNAPP_START'); await runner.runApp(); mark('RUNAPP_RESOLVED');
      } catch(error) { rejected('RUNAPP',error); }
    }
  })).catch(error => rejected('LOADER',error));
} catch(error) { rejected('LOADER',error); }
