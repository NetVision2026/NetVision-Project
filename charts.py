"""Plotly charts rendered as HTML snippets for dashboard.html."""
import plotly.graph_objects as go

CYAN, RED, AMBER, VIOLET = "#38d9e8", "#ff5a5f", "#f5b942", "#b18cff"
LAYOUT = dict(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font=dict(color="#9fb0c3"),
              margin=dict(l=40, r=10, t=10, b=40), height=300, legend=dict(orientation="h"))

def _html(fig):
    fig.update_layout(**LAYOUT)
    return fig.to_html(full_html=False, include_plotlyjs=False, config={"displayModeBar": False})

def build(df, protocols, stats):
    names = [p["name"] for p in protocols]
    proto = go.Figure([go.Bar(name="Normal", x=names, y=[p["normal"] for p in protocols], marker_color=CYAN),
                       go.Bar(name="Anomaly", x=names, y=[p["anomaly"] for p in protocols], marker_color=RED)])
    proto.update_layout(barmode="stack")
    sev = go.Figure(go.Pie(labels=["High", "Medium", "Low"], values=[stats["high"], stats["medium"], stats["low"]],
                           hole=0.5, marker=dict(colors=[RED, AMBER, VIOLET])))
    scat = go.Figure()
    for label, color in (("Normal", CYAN), ("Anomaly", RED)):
        d = df[df.Prediction == label]
        scat.add_trace(go.Scatter(x=d.Packets, y=d.Bytes, mode="markers", name=label, marker=dict(color=color, size=6),
                                  text=d.Source_IP, hovertemplate="%{text}<br>Packets %{x}<br>Bytes %{y}"))
    scat.update_xaxes(type="log", title="Packets", gridcolor="#2a3646")
    scat.update_yaxes(type="log", title="Bytes", gridcolor="#2a3646")
    return {"protocol": _html(proto), "severity": _html(sev), "scatter": _html(scat)}
