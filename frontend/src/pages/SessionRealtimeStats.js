import React, { useState, useEffect, useRef } from 'react';
import io from 'socket.io-client';
import './Realtime.css';
import PipelineNode from '../components/Pipeline/PipelineNode';
import { PIPELINE_DEFINITIONS } from '../constants/pipeline';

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

function SessionRealtimeStats({ sessionId }) {
  const [connected, setConnected] = useState(false);
  const [stats, setStats] = useState(null);

  const socketRef = useRef(null);

  useEffect(() => {
    console.log(`[SessionRealtime] Connecting for session: ${sessionId}`);
    
    const socket = io(SOCKET_URL, {
      transports: ['websocket', 'polling'],
      reconnection: true,
      reconnectionDelay: 1000,
      reconnectionAttempts: 5
    });

    socket.on('connect', () => {
      console.log(`[SessionRealtime] Connected, joining room: session_${sessionId}`);
      setConnected(true);

      socket.emit('join_session', { session_id: sessionId });
    });

    socket.on('disconnect', () => {
      console.log('[SessionRealtime] Disconnected from WebSocket');
      setConnected(false);
    });

    socket.on('joined_session', (data) => {
      console.log('[SessionRealtime] Joined session room:', data);
    });

    socket.on('session_stats_update', (data) => {
      if (data.session_id === sessionId) {
        console.log('[SessionRealtime] Received stats for session:', data.stats);
        setStats(data.stats);
      }
    });

    socketRef.current = socket;

    return () => {
      console.log(`[SessionRealtime] Leaving room: session_${sessionId}`);
      socket.emit('leave_session', { session_id: sessionId });
      socket.disconnect();
    };
  }, [sessionId]);

  if (!stats) {
    return (
      <div className="realtime-container">
        <div className="realtime-disabled-notice">
          <h3>⏳ Đang tải realtime stats...</h3>
          <p>Kết nối WebSocket và đợi dữ liệu đầu tiên</p>
          <div className="connection-status">
            <div className={`status-dot ${connected ? 'connected' : 'disconnected'}`}></div>
            <span>{connected ? 'Connected' : 'Connecting...'}</span>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="realtime-container">
      <div className="realtime-header">
        <div className="realtime-header-left">
          <h2>📊 Realtime Statistics - {sessionId}</h2>
          <div className="connection-status">
            <div className={`status-dot ${connected ? 'connected' : 'disconnected'}`}></div>
            <span>{connected ? 'Live Updates' : 'Disconnected'}</span>
          </div>
        </div>
      </div>

      <div className="realtime-stats-grid">
        <div className="realtime-stat-card primary">
          <div className="stat-icon">📦</div>
          <div className="stat-content">
            <div className="stat-value">{stats.total_packets?.toLocaleString() || 0}</div>
            <div className="stat-label">Total Packets</div>
          </div>
        </div>

        <div className="realtime-stat-card success">
          <div className="stat-icon">⚡</div>
          <div className="stat-content">
            <div className="stat-value">{stats.packets_per_second?.toFixed(1) || 0}</div>
            <div className="stat-label">Packets/Sec</div>
          </div>
        </div>

        <div className="realtime-stat-card warning">
          <div className="stat-icon">⏱️</div>
          <div className="stat-content">
            <div className="stat-value">{stats.uptime_seconds?.toFixed(0) || 0}s</div>
            <div className="stat-label">Uptime</div>
          </div>
        </div>

        <div className="realtime-stat-card info">
          <div className="stat-icon">🎯</div>
          <div className="stat-content">
            <div className="stat-value">{stats.mode?.toUpperCase() || 'N/A'}</div>
            <div className="stat-label">Mode</div>
          </div>
        </div>
      </div>

      {/* NEW: Filter Info Panel */}
      {stats.filter_enabled && (
        <div className="realtime-panel" style={{
          background: 'linear-gradient(135deg, #fff3cd 0%, #ffe69c 100%)',
          border: '2px solid #ffc107',
          marginBottom: '1.5rem'
        }}>
          <h3 style={{ color: '#856404', marginBottom: '1rem' }}>🎯 Trace Filter Active</h3>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '1rem' }}>
            {stats.trace_filter?.src_ip && (
              <div className="filter-item">
                <strong>Source IP:</strong>
                <span style={{ marginLeft: '0.5rem', fontFamily: 'monospace', color: '#495057' }}>
                  {stats.trace_filter.src_ip}
                </span>
              </div>
            )}
            {stats.trace_filter?.dst_ip && (
              <div className="filter-item">
                <strong>Dest IP:</strong>
                <span style={{ marginLeft: '0.5rem', fontFamily: 'monospace', color: '#495057' }}>
                  {stats.trace_filter.dst_ip}
                </span>
              </div>
            )}
            {stats.trace_filter?.src_port && (
              <div className="filter-item">
                <strong>Source Port:</strong>
                <span style={{ marginLeft: '0.5rem', fontFamily: 'monospace', color: '#495057' }}>
                  {stats.trace_filter.src_port}
                </span>
              </div>
            )}
            {stats.trace_filter?.dst_port && (
              <div className="filter-item">
                <strong>Dest Port:</strong>
                <span style={{ marginLeft: '0.5rem', fontFamily: 'monospace', color: '#495057' }}>
                  {stats.trace_filter.dst_port}
                </span>
              </div>
            )}
            {stats.trace_filter?.comm && (
              <div className="filter-item">
                <strong>Process:</strong>
                <span style={{ marginLeft: '0.5rem', fontFamily: 'monospace', color: '#495057' }}>
                  {stats.trace_filter.comm}
                </span>
              </div>
            )}
          </div>
          {stats.filtered_events !== undefined && stats.filtered_events > 0 && (
            <div style={{
              marginTop: '1rem',
              paddingTop: '1rem',
              borderTop: '1px solid #ffc107',
              fontSize: '0.95rem',
              color: '#666'
            }}>
              <strong style={{ color: '#856404' }}>{stats.filtered_events.toLocaleString()}</strong> events filtered out
              {stats.total_events > 0 && (
                <span style={{ marginLeft: '0.5rem' }}>
                  ({((stats.filtered_events / (stats.total_events + stats.filtered_events)) * 100).toFixed(1)}% reduction)
                </span>
              )}
            </div>
          )}
        </div>
      )}

      {/* ENHANCED: Pipeline Statistics Panel */}
      {stats.mode === 'full' && stats.pipelines && Array.isArray(stats.pipelines) && (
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
      {stats.mode === 'full' && stats.total_verdicts && (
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

      {/* NEW: Top Latency Contributors Panel */}
      {stats.mode === 'full' && stats.top_latency && stats.top_latency.length > 0 && (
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

      {/* ENHANCED FULL MODE: Pipeline Flow Visualization with Detailed Metrics */}
      {stats.mode === 'full' && stats.nodes && Object.keys(stats.nodes).length > 0 && (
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

      <div className="realtime-panel full-width">
        <div className="empty-events">
          <p>📈 Stats update mỗi 1 giây qua WebSocket</p>
          <p className="hint">✨ Không cần refresh - tất cả realtime!</p>
        </div>
      </div>
    </div>
  );
}

export default SessionRealtimeStats;