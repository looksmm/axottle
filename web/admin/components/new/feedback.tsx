"use client";

import { motion } from "framer-motion";
import Link from "next/link";

export function PageHeader({
  title,
  description,
  actions,
  breadcrumbs,
  meta,
}: {
  title: React.ReactNode;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  breadcrumbs?: { label: React.ReactNode; href?: string }[];
  meta?: React.ReactNode;
}) {
  return (
    <motion.div
      initial={{ opacity: 0, y: -4 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.25 }}
      className="axo-page-header flex items-start justify-between gap-4 lg:gap-6 mb-5 lg:mb-6 flex-wrap"
    >
      {/* basis-[320px] на телефоне шире экрана — ниже sm колонка заголовка
          занимает всю строку, и блок действий переносится под неё. */}
      <div className="min-w-0 flex-1 basis-full sm:basis-[320px]">
        {breadcrumbs && breadcrumbs.length > 0 && (
          <div className="flex items-center gap-1.5 text-[12px] text-[var(--axo-text-muted)] mb-2">
            {breadcrumbs.map((b, i) => (
              <span key={i} className="inline-flex items-center gap-1.5">
                {i > 0 && (
                  <span className="text-[var(--axo-text-faint)]">/</span>
                )}
                {b.href ? (
                  <Link
                    href={b.href}
                    className="hover:text-[var(--axo-text)] transition-colors"
                  >
                    {b.label}
                  </Link>
                ) : (
                  <span>{b.label}</span>
                )}
              </span>
            ))}
          </div>
        )}
        <h1 className="text-[24px] font-medium tracking-tight text-[var(--axo-text)] leading-tight break-words">
          {title}
        </h1>
        {description && (
          <p className="text-[14px] text-[var(--axo-text-muted)] mt-1.5 max-w-2xl leading-relaxed">
            {description}
          </p>
        )}
        {meta && <div className="mt-3">{meta}</div>}
      </div>
      {/* Actions wrap below the title; hidden desktop tools stay hidden on phones. */}
      {actions && (
        <div className="axo-page-actions flex w-full min-w-0 flex-col items-stretch gap-2 sm:flex-row sm:flex-wrap sm:items-center lg:w-auto lg:shrink-0 max-sm:[&>a]:flex max-sm:[&>a]:flex-col max-sm:[&>a]:items-stretch max-sm:[&>div:not(.hidden)]:flex max-sm:[&>div:not(.hidden)]:flex-col max-sm:[&>div:not(.hidden)]:items-stretch max-sm:[&>div:not(.hidden)]:gap-2">
          {actions}
        </div>
      )}
    </motion.div>
  );
}
