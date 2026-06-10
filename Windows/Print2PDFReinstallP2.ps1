Enable-WindowsOptionalFeature `
    -Online `
    -FeatureName Printing-PrintToPDFServices-Features `
    -All `
    -NoRestart

Restart-Computer
