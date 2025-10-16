# docker native plugin

# run
```docker run -it -v .:/app registry.openevents.fr/supervision/checkmk/package-python-builder:latest```

### Create mkp archive
```mkp build -n docker```

### Unpack mkp archive
```mkp extract -n docker -v <PLUGIN_VERSION>```