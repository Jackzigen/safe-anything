import { WebView } from 'react-native-webview';

export function WebViewer() {
  return (
    <WebView
      source={{ uri: 'file:///android_asset/index.html' }}
      allowFileAccessFromFileURLs={true}
      allowUniversalAccessFromFileURLs
    />
  );
}

export const Safe = () => <WebView allowUniversalAccessFromFileURLs={false} />;
const allowFileAccessFromFileURLs = false;
