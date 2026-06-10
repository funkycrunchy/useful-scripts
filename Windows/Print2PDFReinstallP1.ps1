Disable-WindowsOptionalFeature `
    -Online `
    -FeatureName Printing-PrintToPDFServices-Features `
    -NoRestart

Restart-Computer
