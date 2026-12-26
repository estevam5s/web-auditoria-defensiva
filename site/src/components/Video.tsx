"use client";
import { X } from "lucide-react";
import { useRef } from "react";
export function Video() {
  const d = useRef<HTMLDialogElement>(null), v = useRef<HTMLVideoElement>(null);
  const abre = () => { d.current?.showModal(); v.current?.play().catch(() => {}); };
  const fecha = () => { v.current?.pause(); d.current?.close(); };
  return (
    <section className="filme" data-escuro>
      <button type="button" onClick={abre} aria-label="Assistir: uma auditoria do começo ao fim"><img src="/site/sala.webp" alt="" loading="lazy" /><i /><span className="tocar"><b /></span><em>Uma auditoria do começo ao fim, em 22 segundos</em></button>
      <dialog ref={d} onClose={() => v.current?.pause()} onClick={(e) => e.target === d.current && fecha()}><button type="button" onClick={fecha} aria-label="Fechar"><X /></button><video ref={v} src="/site/auditoria.mp4" poster="/site/tela-auditoria.webp" controls playsInline preload="none" /></dialog>
    </section>
  );
}
