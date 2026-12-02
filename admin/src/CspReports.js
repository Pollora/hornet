import { __, _n, sprintf } from '@wordpress/i18n';
import { Notice } from '@wordpress/components';
import { whenLabel } from './util';

/**
 * What browsers reported of the Content-Security-Policy, counted by directive and refused source. Anybody can send a report, so every
 * value is shown as text and none of it as a link.
 */
export default function CspReports( { csp, network = false } ) {
	return (
		<div className="hornet-csp">
			<p>
				{ __(
					'What browsers reported of the Content-Security-Policy, counted. Anybody can send a report: read these as hints, not as proof.',
					'pollora-hornet'
				) }{ ' ' }
				{ sprintf(
					/* translators: %d: number of days */
					_n(
						'A count is forgotten %d day after its first report.',
						'A count is forgotten %d days after its first report.',
						csp.retention_days,
						'pollora-hornet'
					),
					csp.retention_days
				) }
			</p>
			{ network && (
				<p>
					{ __(
						'On a network, these are the reports of the main site. For another site, run: wp hornet csp list --url=<site address>',
						'pollora-hornet'
					) }
				</p>
			) }
			{ ! csp.collect && (
				<Notice status="info" isDismissible={ false }>
					{ __( 'Reports are no longer collected. These counts are what was kept before.', 'pollora-hornet' ) }
				</Notice>
			) }
			{ csp.discarded > 0 && (
				<Notice status="warning" isDismissible={ false }>
					{ sprintf(
						/* translators: %d: number of reports */
						_n(
							'The list is full: %d report was left out of it.',
							'The list is full: %d reports were left out of it.',
							csp.discarded,
							'pollora-hornet'
						),
						csp.discarded
					) }
				</Notice>
			) }
			{ csp.entries.length === 0 ? (
				<p className="hornet-empty">{ __( 'No report is counted yet.', 'pollora-hornet' ) }</p>
			) : (
				<div className="hornet-scroll">
					<table className="widefat striped hornet-table">
						<thead>
							<tr>
								<th>{ __( 'Directive', 'pollora-hornet' ) }</th>
								<th>{ __( 'Blocked source', 'pollora-hornet' ) }</th>
								<th>{ __( 'Reports', 'pollora-hornet' ) }</th>
								<th>{ __( 'First seen', 'pollora-hornet' ) }</th>
								<th>{ __( 'Last seen', 'pollora-hornet' ) }</th>
							</tr>
						</thead>
						<tbody>
							{ csp.entries.map( ( entry ) => (
								<tr key={ `${ entry.directive } ${ entry.blocked }` }>
									<td>
										<code>{ entry.directive }</code>
									</td>
									<td>
										<code>{ entry.blocked }</code>
									</td>
									<td>{ entry.count }</td>
									<td>{ whenLabel( entry.first_seen ) }</td>
									<td>{ whenLabel( entry.last_seen ) }</td>
								</tr>
							) ) }
						</tbody>
					</table>
				</div>
			) }
		</div>
	);
}
