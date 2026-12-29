import {installProductRuntimeBridge} from './product_runtime_bridge.mjs';

// This entry is installed only on the exact Dev-only synthetic build.
if(location.origin!=='https://iamina-web.example.invalid'||!isSecureContext){
  throw new Error('D1 product QA origin refused');
}
installProductRuntimeBridge();
const script=document.createElement('script');
script.src=new URL('flutter_bootstrap.js',document.baseURI).href;
script.async=true;
document.body.append(script);
