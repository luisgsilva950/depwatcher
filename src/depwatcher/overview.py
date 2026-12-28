"""Expanded read-only view of the menu's local schedule and alerts."""

from pathlib import Path

import AppKit as A
from Foundation import NSMakeRect

from .chart import MalwareHistoryChart, run_detail
from .progress import safe_text
from .reader_window import ReaderWindow


class ScanOverview(ReaderWindow):
    def __init__(self, target, icon):
        super().__init__('DepWatcher · Scan overview', target, 'refreshOverview:')
        self.window.setContentMinSize_((560, 420))
        self.refresh.setKeyEquivalent_('r')
        content = self.window.contentView()
        scroll = self.text.enclosingScrollView()
        scroll.setFrame_(NSMakeRect(16, 16, 648, 245))
        top = A.NSViewMinYMargin
        width = A.NSViewWidthSizable
        shield = A.NSImageView.alloc().initWithFrame_(NSMakeRect(20, 437, 40, 40))
        shield.setImage_(icon)
        shield.setAutoresizingMask_(top)
        content.addSubview_(shield)
        self.target = A.NSTextField.labelWithString_('')
        self.target.setFont_(A.NSFont.systemFontOfSize_(15))
        self.target.setTextColor_(A.NSColor.secondaryLabelColor())
        self.target.setFrame_(NSMakeRect(72, 452, 486, 23))
        self.target.setLineBreakMode_(A.NSLineBreakByTruncatingTail)
        self.target.setAutoresizingMask_(top | width)
        content.addSubview_(self.target)
        self.verdict = A.NSTextField.labelWithString_('')
        self.verdict.setFont_(A.NSFont.boldSystemFontOfSize_(18))
        self.verdict.setFrame_(NSMakeRect(72, 426, 592, 25))
        self.verdict.setLineBreakMode_(A.NSLineBreakByTruncatingTail)
        self.verdict.setAutoresizingMask_(top | width)
        content.addSubview_(self.verdict)
        self.timestamp = A.NSTextField.labelWithString_('')
        self.timestamp.setTextColor_(A.NSColor.secondaryLabelColor())
        self.timestamp.setFrame_(NSMakeRect(72, 404, 592, 20))
        self.timestamp.setAutoresizingMask_(top | width)
        content.addSubview_(self.timestamp)
        self.pending = A.NSTextField.labelWithString_('')
        self.pending.setFrame_(NSMakeRect(72, 382, 592, 20))
        self.pending.setLineBreakMode_(A.NSLineBreakByTruncatingTail)
        self.pending.setAutoresizingMask_(top | width)
        content.addSubview_(self.pending)
        self.chart = MalwareHistoryChart.alloc().initWithFrame_(NSMakeRect(16, 271, 648, 106))
        self.chart.setAutoresizingMask_(top | width)
        self.chart.show([])
        content.addSubview_(self.chart)
        self.window.setContentSize_((680, 510))

    def update(self, state, verdict, timestamp, notices):
        config = (state or {}).get('config')
        history = (state or {}).get('history', [])
        path = Path(config['path']) if config else None
        self.target.setStringValue_(safe_text(path.name or path) if path else 'Scan overview')
        self.verdict.setStringValue_(verdict)
        self.verdict.setToolTip_(verdict)
        self.timestamp.setStringValue_(timestamp)
        self.target.setToolTip_(safe_text(path) if path else None)
        self.chart.show(history[-50:])
        if state is None:
            schedule = 'Schedule unavailable.'
        elif config:
            enabled = 'Enabled' if state['enabled'] else 'Disabled'
            loaded = 'loaded' if state['loaded'] else 'unloaded'
            interval = config['interval']
            cadence = f'{interval // 60} min' if interval % 60 == 0 else f'{interval} seconds'
            schedule = f'{enabled} · every {cadence} · agent {loaded}'
        else:
            schedule = 'Choose a project from the shield menu to configure scheduled scans.'
        if notices is None:
            alerts = 'Pending alerts unavailable.'
        elif not notices:
            alerts = 'No pending alerts'
        else:
            count = sum(notice['malware'] for notice in notices)
            lower_bound = any(not notice['complete'] for notice in notices)
            alerts = f'{"At least " if lower_bound else ""}{count} malware pending review'
        self.pending.setStringValue_(alerts)
        self.pending.setFrameOrigin_(
            (72, self.timestamp.frame().origin.y - (22 if timestamp else 0))
        )
        self.pending.setTextColor_(
            A.NSColor.secondaryLabelColor() if notices == [] else A.NSColor.labelColor()
        )
        scroll = self.text.enclosingScrollView()
        rect = scroll.frame()
        chart = self.chart.frame()
        top = A.NSMinY(chart) if history else A.NSMaxY(chart)
        rect.size.height = top - rect.origin.y - 10
        scroll.setFrame_(rect)
        details = [
            'Schedule',
            schedule,
            *([safe_text(path)] if path else []),
            '',
            'Malware alerts',
            alerts,
        ]
        for notice in notices or []:
            count = (
                str(notice['malware']) if notice['complete'] else f'at least {notice["malware"]}'
            )
            details.append(f'{safe_text(notice["path"])} · {count} malware')
        details.extend(('', 'Run history · newest first'))
        details.extend(run_detail(run) for run in reversed(history))
        if not history:
            details.append('No scheduled runs recorded for this target.')
        self.text.setString_('\n'.join(details))
        storage = self.text.textStorage()
        storage.addAttribute_value_range_(
            A.NSFontAttributeName, A.NSFont.systemFontOfSize_(14), (0, storage.length())
        )
        for heading in ('Schedule', 'Malware alerts', 'Run history · newest first'):
            span = storage.mutableString().rangeOfString_(heading)
            storage.addAttribute_value_range_(
                A.NSFontAttributeName, A.NSFont.boldSystemFontOfSize_(14), span
            )
