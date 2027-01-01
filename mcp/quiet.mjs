// Nothing a parser prints may reach stdout, which carries the protocol in stdio mode.
console.log = console.info = console.debug = console.warn = console.error;
