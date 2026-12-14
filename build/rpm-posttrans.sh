# On an rpm upgrade the old package's removal script runs after the new one is installed and takes the
# `cortextrace` command away. This runs last, so it puts the command back (also when upgrading from beta.3).
if type update-alternatives >/dev/null 2>&1; then
    update-alternatives --install /usr/bin/cortextrace cortextrace /opt/Cortextrace/cortextrace 100 || ln -sf /opt/Cortextrace/cortextrace /usr/bin/cortextrace
else
    ln -sf /opt/Cortextrace/cortextrace /usr/bin/cortextrace
fi
