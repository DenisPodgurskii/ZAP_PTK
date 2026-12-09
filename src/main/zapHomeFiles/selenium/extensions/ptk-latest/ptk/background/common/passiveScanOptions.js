// Built-in strategies shown in Manage Scans and the AI observation editor.
export const PASSIVE_SCAN_OPTIONS = Object.freeze({
    iastStrategy: {
        engine: 'IAST',
        choices: [
            { value: 'SMART', label: 'Smart (recommended)' },
            { value: 'COMPREHENSIVE', label: 'Comprehensive' }
        ]
    },
    sastStrategy: {
        engine: 'SAST',
        choices: [
            { value: 0, label: 'Taint and pattern rules' },
            { value: 1, label: 'Taint rules only' }
        ]
    }
})
