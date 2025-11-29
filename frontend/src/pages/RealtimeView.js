import React, { useState, useEffect, useRef } from 'react';
import axios from 'axios';
import io from 'socket.io-client';
import './Realtime.css';
import PipelineNode from '../components/Pipeline/PipelineNode';
import AlertNotification from '../components/Shared/AlertNotification';
import PacketVolumeChart from '../components/Metrics/PacketVolumeChart';
import VerdictTimeSeriesChart from '../components/Metrics/VerdictTimeSeriesChart';
import { HOOK_ORDER, LAYER_ORDER, HOOK_ICONS, PIPELINE_DEFINITIONS } from '../constants/pipeline';

const API_BASE = process.env.REACT_APP_API_BASE || 'http://localhost:5000/api';
const SOCKET_URL = process.env.REACT_APP_SOCKET_URL || 'http://localhost:5000';

function getDropRateColor(dropRate) {
  if (dropRate <= 1) {
    return { bg: 'rgba(40, 167, 69, 0.1)', border: '#28a745', text: '#28a745' };
  } else if (dropRate <= 3) {
    return { bg: 'rgba(255, 193, 7, 0.1)', border: '#ffc107', text: '#f0ad4e' };
  } else {
    return { bg: 'rgba(220, 53, 69, 0.1)', border: '#dc3545', text: '#dc3545' };
  }
}

function RealtimeView() {
  const [enabled, setEnabled] = useState(false);
  const [connected, setConnected] = useState(false);
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [expandedHooks, setExpandedHooks] = useState(new Set()); // Track multiple expanded hooks

  const socketRef = useRef(null);

  useEffect(() => {
    const socket = io(SOCKET_URL, {
      transports: ['websocket', 'polling'],
      reconnection: true,
      reconnectionDelay: 1000,
      reconnectionAttempts: 5
    });

    socket.on('connect', () => {
      console.log('[Realtime] Connected to WebSocket');
      setConnected(true);
      loadStats();
    });

    socket.on('disconnect', () => {
      console.log('[Realtime] Disconnected from WebSocket');
      setConnected(false);
    });

    socket.on('stats_update', (stats) => {
      console.log('[Realtime] Received stats_update:', stats);
      setStats(stats);
    });

    socket.on('status', (status) => {
      setEnabled(status.enabled);
    });

    socketRef.current = socket;

    return () => {
      socket.disconnect();
    };
  }, []);

  useEffect(() => {
    if (enabled && connected) {
      const interval = setInterval(loadStats, 1000);
      return () => clearInterval(interval);
    }
  }, [enabled, connected]);

  const loadStats = async () => {
    try {
      const res = await axios.get(`${API_BASE}/realtime/stats`);
      setStats(res.data);
      setEnabled(res.data.enabled);
    } catch (err) {
      console.error('[Realtime] Failed to load stats:', err);
    }
  };

  const toggleRealtime = async () => {
    setLoading(true);
    setError(null);
    
    try {
      if (enabled) {
        await axios.post(`${API_BASE}/realtime/disable`);
        setEnabled(false);
        setExpandedHooks(new Set());
      } else {
        await axios.post(`${API_BASE}/realtime/enable`);
        setEnabled(true);
      }
      await loadStats();
    } catch (err) {
      setError(err.response?.data?.error || 'Failed to toggle realtime');
    } finally {
      setLoading(false);
    }
  };

  const resetStats = async () => {
    setLoading(true);
    try {
      await axios.post(`${API_BASE}/realtime/reset`);
      setExpandedHooks(new Set());
      await loadStats();
    } catch (err) {
      setError('Failed to reset stats');
    } finally {
      setLoading(false);
    }
  };

  const toggleHookExpansion = (hookName) => {
    setExpandedHooks(prev => {
      const newSet = new Set(prev);
      if (newSet.has(hookName)) {
        newSet.delete(hookName);
      } else {
        newSet.add(hookName);
      }
      return newSet;
    });
  };

  return (
    <div className="realtime-container">
      {/* Alert Notifications (top-right corner) */}
      <AlertNotification enabled={enabled} />
      {/* Header */}
      <div className="realtime-header">
        <div className="realtime-header-left">
          <h2>🔄 Realtime Packet Tracer</h2>
          <div className="connection-status">
            <div className={`status-dot ${connected ? 'connected' : 'disconnected'}`}></div>
            <span>{connected ? 'Connected' : 'Disconnected'}</span>
          </div>
        </div>
        <div className="realtime-header-right">
          <button
            className={`realtime-btn ${enabled ? 'danger' : 'primary'}`}
            onClick={toggleRealtime}
            disabled={loading}
          >
            {loading ? '⏳' : enabled ? '⏸️ Disable' : '▶️ Enable'}
          </button>
          <button
            className="realtime-btn secondary"
            onClick={resetStats}
            disabled={loading || !enabled}
          >
            🔄 Reset
          </button>
        </div>
      </div>

      {error && (
        <div className="realtime-error">
          <span>{error}</span>
          <button onClick={() => setError(null)}>×</button>
        </div>
      )}

      {!enabled ? (
        <div className="realtime-disabled-notice">
          <h3>⚙️ Realtime Tracing Disabled</h3>
          <p>Click "Enable" to start tracing packets in real-time</p>
          <p className="hint">🚀 Monitor packet flow through all netfilter hooks</p>
        </div>
      ) : (
        <>
          <div className="realtime-stats-grid">
            <div className="realtime-stat-card primary">
              <div className="stat-icon">📊</div>
              <div className="stat-content">
                <div className="stat-value">{stats?.total_packets || 0}</div>
                <div className="stat-label">Total Packets</div>
              </div>
            </div>

            <div className="realtime-stat-card success">
              <div className="stat-icon">⚡</div>
              <div className="stat-content">
                <div className="stat-value">{stats?.packets_per_second?.toFixed(1) || 0}</div>
                <div className="stat-label">Packets/Second</div>
              </div>
            </div>

            <div className="realtime-stat-card warning">
              <div className="stat-icon">⏱️</div>
              <div className="stat-content">
                <div className="stat-value">{stats?.uptime_seconds?.toFixed(0) || 0}s</div>
                <div className="stat-label">Uptime</div>
              </div>
            </div>

            <div className="realtime-stat-card info">
              <div className="stat-icon">🪝</div>
              <div className="stat-content">
                <div className="stat-value">{Object.keys(stats?.hooks || {}).length}</div>
                <div className="stat-label">Active Hooks</div>
              </div>
            </div>
          </div>

          {/* ENHANCED: Pipeline Statistics Panel */}
          {stats && stats.pipelines && Array.isArray(stats.pipelines) && (
            <div className="realtime-panel full-width">
              <h3>🚀 Pipeline Statistics</h3>
              <div className="pipeline-stats-grid">
                {stats.pipelines.map((pipelineData) => {
                  if (!pipelineData || pipelineData.started === 0) return null;

                  const completionRate = pipelineData.started > 0
                    ? ((pipelineData.completed / pipelineData.started) * 100).toFixed(1)
                    : 0;

                  return (
                    <div key={pipelineData.name} className="pipeline-stat-card">
                      <div className="pipeline-stat-header">{pipelineData.name}</div>
                      <div className="pipeline-stat-row">
                        <span className="pipeline-stat-label">Started:</span>
                        <span className="pipeline-stat-value success">{pipelineData.started.toLocaleString()}</span>
                      </div>
                      <div className="pipeline-stat-row">
                        <span className="pipeline-stat-label">In-Flight:</span>
                        <span className="pipeline-stat-value warning">{pipelineData.in_progress.toLocaleString()}</span>
                      </div>
                      <div className="pipeline-stat-row">
                        <span className="pipeline-stat-label">Completed:</span>
                        <span className="pipeline-stat-value primary">{pipelineData.completed.toLocaleString()}</span>
                      </div>
                      <div className="pipeline-stat-row">
                        <span className="pipeline-stat-label">Completion:</span>
                        <span className="pipeline-stat-value info">{completionRate}%</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* ENHANCED: Netfilter Verdict Statistics Panel */}
          {stats && stats.total_verdicts && (
            <div className="realtime-panel full-width">
              <h3>⚖️ Netfilter Verdict Statistics</h3>
              <div className="verdict-stats-grid">
                {(() => {
                  // Define fixed verdict list with colors and icons (all 11 verdict types)
                  const verdictDefinitions = [
                    { name: 'ACCEPT', color: '#28a745', icon: '✓', bgColor: 'rgba(40, 167, 69, 0.1)' },
                    { name: 'DROP', color: '#dc3545', icon: '✗', bgColor: 'rgba(220, 53, 69, 0.1)' },
                    { name: 'STOLEN', color: '#6c757d', icon: '⚡', bgColor: 'rgba(108, 117, 125, 0.1)' },
                    { name: 'QUEUE', color: '#ffc107', icon: '⏸', bgColor: 'rgba(255, 193, 7, 0.1)' },
                    { name: 'REPEAT', color: '#17a2b8', icon: '🔄', bgColor: 'rgba(23, 162, 184, 0.1)' },
                    { name: 'STOP', color: '#fd7e14', icon: '⏹', bgColor: 'rgba(253, 126, 20, 0.1)' },
                    { name: 'CONTINUE', color: '#6610f2', icon: '⏩', bgColor: 'rgba(102, 16, 242, 0.1)' },
                    { name: 'RETURN', color: '#e83e8c', icon: '↩', bgColor: 'rgba(232, 62, 140, 0.1)' },
                    { name: 'JUMP', color: '#20c997', icon: '↗', bgColor: 'rgba(32, 201, 151, 0.1)' },
                    { name: 'GOTO', color: '#fd7e14', icon: '➜', bgColor: 'rgba(253, 126, 20, 0.1)' },
                    { name: 'BREAK', color: '#6f42c1', icon: '⏸', bgColor: 'rgba(111, 66, 193, 0.1)' }
                  ];

                  const total = Object.values(stats.total_verdicts).reduce((sum, c) => sum + c, 0);

                  return verdictDefinitions.map(({ name, color, icon, bgColor }) => {
                    const count = stats.total_verdicts[name] || 0;
                    const percentage = total > 0 ? ((count / total) * 100).toFixed(1) : 0;

                    return (
                      <div key={name} className="verdict-stat-card" style={{ borderColor: color, backgroundColor: bgColor }}>
                        <div className="verdict-stat-icon" style={{ backgroundColor: color }}>
                          {icon}
                        </div>
                        <div className="verdict-stat-content">
                          <div className="verdict-stat-name" style={{ color }}>{name}</div>
                          <div className="verdict-stat-count">{count.toLocaleString()}</div>
                          <div className="verdict-stat-percentage">{percentage}%</div>
                        </div>
                      </div>
                    );
                  });
                })()}
              </div>
            </div>
          )}

          {/* Time-Series Metrics Charts */}
          <div style={{ marginTop: '24px' }}>
            <PacketVolumeChart />
          </div>

          <div style={{ marginTop: '24px' }}>
            <VerdictTimeSeriesChart />
          </div>

          {/* NEW: Top Latency Contributors Panel */}
          {stats && stats.top_latency && stats.top_latency.length > 0 && (
            <div className="realtime-panel full-width">
              <h3>🔥 Top Latency Contributors</h3>
              <p className="panel-subtitle">Nodes with highest average processing time - potential bottlenecks</p>
              <div className="latency-ranking-grid">
                {stats.top_latency.slice(0, 5).map((item, index) => {
                  // Color gradient from red (highest) to yellow (lowest)
                  const colors = [
                    { bg: 'rgba(220, 53, 69, 0.15)', border: '#dc3545', icon: '🔴' },  // Red
                    { bg: 'rgba(253, 126, 20, 0.15)', border: '#fd7e14', icon: '🟠' },  // Orange
                    { bg: 'rgba(255, 193, 7, 0.15)', border: '#ffc107', icon: '🟡' },   // Yellow
                    { bg: 'rgba(40, 167, 69, 0.15)', border: '#28a745', icon: '🟢' },   // Green
                    { bg: 'rgba(23, 162, 184, 0.15)', border: '#17a2b8', icon: '🔵' }   // Blue
                  ];
                  const colorScheme = colors[index] || colors[4];

                  return (
                    <div key={item.node} className="latency-rank-card" style={{
                      backgroundColor: colorScheme.bg,
                      borderColor: colorScheme.border
                    }}>
                      <div className="latency-rank-number">
                        {colorScheme.icon} #{index + 1}
                      </div>
                      <div className="latency-rank-content">
                        <div className="latency-rank-node">{item.node}</div>
                        <div className="latency-rank-stats">
                          <div className="latency-rank-stat">
                            <span className="latency-rank-label">Avg Latency:</span>
                            <span className="latency-rank-value" style={{ color: colorScheme.border }}>
                              {item.avg_latency_us.toFixed(1)} µs
                            </span>
                          </div>
                          <div className="latency-rank-stat">
                            <span className="latency-rank-label">Sample Count:</span>
                            <span className="latency-rank-value">{item.count.toLocaleString()}</span>
                          </div>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* ENHANCED: Pipeline Flow Visualization with Detailed Metrics */}
          {stats && stats.nodes && Object.keys(stats.nodes).length > 0 && (
            <div className="realtime-panel full-width">
              <h3>🔄 Enhanced Packet Pipeline Flow</h3>

              <div className="pipeline-flow-container">
                {(() => {
                  const inboundNodes = PIPELINE_DEFINITIONS.Inbound.mainFlow.concat(
                    ...Object.values(PIPELINE_DEFINITIONS.Inbound.branches)
                  );
                  const inboundCounts = inboundNodes.map(s => stats.nodes[s.name]?.count || 0);
                  const hasInbound = inboundCounts.some(c => c > 0);

                  if (!hasInbound) return null;

                  const maxCount = Math.max(...inboundCounts);

                  return (
                    <div className="pipeline-direction">
                      <div className="pipeline-direction-header">
                        <span className="pipeline-direction-icon">📥</span>
                        <h4>Inbound Traffic</h4>
                        <span className="pipeline-event-count">
                          {inboundCounts.reduce((sum, val) => sum + val, 0).toLocaleString()} events
                        </span>
                      </div>

                      <div className="pipeline-main-flow">
                        <div className="pipeline-stages">
                          {PIPELINE_DEFINITIONS.Inbound.mainFlow.map((stageDef, index, arr) => {
                            const nodeData = stats.nodes[stageDef.name];
                            const isActive = nodeData && nodeData.count > 0;

                            return (
                              <React.Fragment key={stageDef.name}>
                                <PipelineNode
                                  stageDef={stageDef}
                                  nodeData={nodeData}
                                  maxCount={maxCount}
                                  isActive={isActive}
                                />
                                {index < arr.length - 1 && (
                                  <div className="stage-arrow" style={{
                                    color: isActive ? stageDef.color : '#999'
                                  }}>→</div>
                                )}
                              </React.Fragment>
                            );
                          })}
                        </div>
                      </div>

                      <div className="pipeline-branches">
                        <div className="pipeline-branch local">
                          <div className="branch-header">
                            <span className="branch-arrow">⤷</span>
                            <span className="branch-label">Local Delivery</span>
                          </div>
                          <div className="pipeline-stages">
                            {PIPELINE_DEFINITIONS.Inbound.branches['Local Delivery'].map((stageDef, index, arr) => {
                              const nodeData = stats.nodes[stageDef.name];
                              const isActive = nodeData && nodeData.count > 0;

                              return (
                                <React.Fragment key={stageDef.name}>
                                  <PipelineNode
                                    stageDef={stageDef}
                                    nodeData={nodeData}
                                    maxCount={maxCount}
                                    isActive={isActive}
                                  />
                                  {index < arr.length - 1 && (
                                    <div className="stage-arrow" style={{
                                      color: isActive ? stageDef.color : '#999'
                                    }}>→</div>
                                  )}
                                </React.Fragment>
                              );
                            })}
                          </div>
                        </div>

                        <div className="pipeline-branch forward">
                          <div className="branch-header">
                            <span className="branch-arrow">⤷</span>
                            <span className="branch-label">Forward</span>
                          </div>
                          <div className="pipeline-stages">
                            {PIPELINE_DEFINITIONS.Inbound.branches['Forward'].map((stageDef, index, arr) => {
                              const nodeData = stats.nodes[stageDef.name];
                              const isActive = nodeData && nodeData.count > 0;

                              return (
                                <React.Fragment key={stageDef.name}>
                                  <PipelineNode
                                    stageDef={stageDef}
                                    nodeData={nodeData}
                                    maxCount={maxCount}
                                    isActive={isActive}
                                  />
                                  {index < arr.length - 1 && (
                                    <div className="stage-arrow" style={{
                                      color: isActive ? stageDef.color : '#999'
                                    }}>→</div>
                                  )}
                                </React.Fragment>
                              );
                            })}
                          </div>
                        </div>
                      </div>
                    </div>
                  );
                })()}

                {(() => {
                  const outboundCounts = PIPELINE_DEFINITIONS.Outbound.map(s => stats.nodes[s.name]?.count || 0);
                  const hasOutbound = outboundCounts.some(c => c > 0);

                  if (!hasOutbound) return null;

                  const maxCount = Math.max(...outboundCounts);

                  return (
                    <div className="pipeline-direction">
                      <div className="pipeline-direction-header">
                        <span className="pipeline-direction-icon">📤</span>
                        <h4>Outbound Traffic</h4>
                        <span className="pipeline-event-count">
                          {outboundCounts.reduce((sum, val) => sum + val, 0).toLocaleString()} events
                        </span>
                      </div>

                      <div className="pipeline-stages">
                        {PIPELINE_DEFINITIONS.Outbound.map((stageDef, index, arr) => {
                          const nodeData = stats.nodes[stageDef.name];
                          const isActive = nodeData && nodeData.count > 0;

                          return (
                            <React.Fragment key={stageDef.name}>
                              <PipelineNode
                                stageDef={stageDef}
                                nodeData={nodeData}
                                maxCount={maxCount}
                                isActive={isActive}
                              />
                              {index < arr.length - 1 && (
                                <div className="stage-arrow" style={{
                                  color: isActive ? stageDef.color : '#999'
                                }}>→</div>
                              )}
                            </React.Fragment>
                          );
                        })}
                      </div>
                    </div>
                  );
                })()}
              </div>
            </div>
          )}

          {stats && stats.hooks && (
            <div className="realtime-panel full-width">
              <h3>🔄 Packet Flow Pipeline: Netfilter Hooks</h3>

              <div className="hook-pipeline">
                {HOOK_ORDER.map((hookName, index) => {
                  const hookData = stats.hooks[hookName];
                  const isExpanded = expandedHooks.has(hookName);

                  if (!hookData) {
                    return (
                      <div key={hookName} className="hook-pipeline-item">
                        <div className="hook-node inactive">
                          <div className="hook-icon">{HOOK_ICONS[hookName]}</div>
                          <div className="hook-name">{hookName}</div>
                          <div className="hook-info">No data</div>
                        </div>
                        {index < HOOK_ORDER.length - 1 && (
                          <div className="hook-arrow inactive">→</div>
                        )}
                      </div>
                    );
                  }

                  const totalPackets = hookData.packets_total || 0;
                  const layersData = hookData.layers || {};
                  const avgDropRate = Object.values(layersData).length > 0
                    ? Object.values(layersData).reduce((sum, l) => sum + (l.drop_rate || 0), 0) / Object.values(layersData).length
                    : 0;
                  const avgLatency = Object.values(layersData).length > 0
                    ? Object.values(layersData).reduce((sum, l) => sum + (l.avg_latency_ms || 0), 0) / Object.values(layersData).length
                    : 0;

                  const colors = getDropRateColor(avgDropRate);

                  return (
                    <div key={hookName} className="hook-pipeline-item">
                      <div 
                        className={`hook-node active ${isExpanded ? 'expanded' : ''}`}
                        style={{
                          backgroundColor: colors.bg,
                          borderColor: colors.border,
                          boxShadow: `0 0 15px ${colors.border}40`
                        }}
                        onClick={() => toggleHookExpansion(hookName)}
                      >
                        <div className="hook-icon">{HOOK_ICONS[hookName]}</div>
                        <div className="hook-name">{hookName}</div>
                        <div className="hook-stats">
                          <div className="hook-stat">
                            <span className="label">📦</span>
                            <span className="value">{totalPackets.toLocaleString()} pkts</span>
                          </div>
                          <div className="hook-stat">
                            <span className="label">🚫</span>
                            <span className="value" style={{ color: colors.text }}>
                              {avgDropRate.toFixed(1)}%
                            </span>
                          </div>
                          <div className="hook-stat">
                            <span className="label">⏱️</span>
                            <span className="value">{avgLatency.toFixed(2)} ms</span>
                          </div>
                        </div>
                        <div className="hook-expand-hint">
                          {isExpanded ? '▼ Click to collapse' : '▶ Click to expand layers'}
                        </div>
                      </div>

                      {index < HOOK_ORDER.length - 1 && (
                        <div className="hook-arrow active">→</div>
                      )}

                      {isExpanded && (
                        <div className="layers-container">
                          {Object.keys(layersData).length === 0 ? (
                            <div className="no-layers-message">
                              <p>ℹ️ No layer data available for this hook</p>
                              <p className="hint">Layers will appear as packets flow through</p>
                            </div>
                          ) : (
                            LAYER_ORDER.map(layerName => {
                              const layerData = layersData[layerName];
                              if (!layerData) return null;

                              const layerColors = getDropRateColor(layerData.drop_rate || 0);
                              const verdictText = Object.entries(layerData.verdict_breakdown || {})
                                .map(([v, c]) => `${v}: ${((c / layerData.packets_in) * 100).toFixed(0)}%`)
                                .join(', ');

                              return (
                                <div 
                                  key={layerName} 
                                  className="layer-node"
                                  style={{
                                    backgroundColor: layerColors.bg,
                                    borderColor: layerColors.border
                                  }}
                                >
                                  <div className="layer-header">
                                    <span className="layer-icon">🧱</span>
                                    <span className="layer-name">{layerName}</span>
                                  </div>
                                  <div className="layer-details">
                                    <div className="layer-stat">
                                      <span className="label">Packets:</span>
                                      <span className="value">{layerData.packets_in}</span>
                                    </div>
                                    <div className="layer-stat">
                                      <span className="label">Drop:</span>
                                      <span className="value" style={{ color: layerColors.text }}>
                                        {(layerData.drop_rate || 0).toFixed(1)}%
                                      </span>
                                    </div>
                                    {layerData.avg_latency_ms > 0 && (
                                      <div className="layer-stat">
                                        <span className="label">Latency:</span>
                                        <span className="value">{layerData.avg_latency_ms.toFixed(2)} ms</span>
                                      </div>
                                    )}
                                    {verdictText && (
                                      <div className="layer-stat">
                                        <span className="label">Verdicts:</span>
                                        <span className="value small">{verdictText}</span>
                                      </div>
                                    )}
                                    {layerData.top_function && (
                                      <div className="layer-stat">
                                        <span className="label">Top Func:</span>
                                        <span className="value small mono">
                                          {layerData.top_function} ({layerData.top_function_calls})
                                        </span>
                                      </div>
                                    )}
                                    {Object.keys(layerData.error_breakdown || {}).length > 0 && (
                                      <div className="layer-stat">
                                        <span className="label">Errors:</span>
                                        <span className="value small">
                                          {Object.entries(layerData.error_breakdown)
                                            .filter(([_, count]) => count > 0)
                                            .map(([error, count]) => `${error} (${count})`)
                                            .join(', ') || 'None'}
                                        </span>
                                      </div>
                                    )}
                                  </div>
                                </div>
                              );
                            })
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Hook Distribution */}
          {stats && stats.hooks && Object.keys(stats.hooks).length > 0 && (
            <div className="realtime-panel">
              <h3>🪝 Hook Distribution</h3>
              <div className="hook-bars">
                {Object.entries(stats.hooks).map(([hook, hookData]) => {
                  const maxCount = Math.max(...Object.values(stats.hooks).map(h => h.packets_total || 0));
                  const percentage = maxCount > 0 ? ((hookData.packets_total || 0) / maxCount) * 100 : 0;
                  const colors = getDropRateColor(
                    Object.values(hookData.layers || {}).length > 0
                      ? Object.values(hookData.layers).reduce((sum, l) => sum + (l.drop_rate || 0), 0) / Object.values(hookData.layers).length
                      : 0
                  );

                  return (
                    <div key={hook} className="hook-bar-item">
                      <div className="hook-bar-label">
                        <span>{HOOK_ICONS[hook]} {hook}</span>
                        <span className="hook-bar-count">{hookData.packets_total || 0}</span>
                      </div>
                      <div className="hook-bar">
                        <div 
                          className="hook-bar-fill" 
                          style={{ 
                            width: `${percentage}%`,
                            background: colors.border
                          }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

        </>
      )}
    </div>
  );
}

export default RealtimeView;