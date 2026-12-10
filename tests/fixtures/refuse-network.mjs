globalThis.fetch = async (url) => {
  throw new Error("refused network " + url);
};
