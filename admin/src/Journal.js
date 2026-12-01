import { __, _n, sprintf } from '@wordpress/i18n';
import { useCallback, useEffect, useState } from '@wordpress/element';
import { Button, Notice, SelectControl, Spinner } from '@wordpress/components';
import { getJournal } from './api';
import { sourceLabel, whenLabel } from './util';

const SOURCES = [ 'web', 'admin', 'rest', 'ajax', 'xmlrpc', 'cli', 'cron' ];

/**
 * The journal: who did what, from where, newest first. It is off unless the owner turned it on in the settings file, and says so.
 * Only public parts of @wordpress/components, like the rest of the screen.
 *
 * On a multisite network it shows the journals of the sites together, each with its own setting: the server says whether any
 * keeps one, and what it could not read or did not reach.
 */
export default function Journal( { enabled, groups, network = false } ) {
	const [ type, setType ] = useState( '' );
	const [ source, setSource ] = useState( '' );
	const [ site, setSite ] = useState( '0' );
	const [ page, setPage ] = useState( 1 );
	const [ data, setData ] = useState( null );
	const [ error, setError ] = useState( null );

	const load = useCallback( async () => {
		try {
			setData( await getJournal( { type, source, page, network, site: Number( site ) } ) );
			setError( null );
		} catch ( failure ) {
			setError( failure?.message ?? __( 'The journal could not be read.', 'pollora-hornet' ) );
		}
	}, [ type, source, page, network, site ] );

	// On a network, the setting of the site that shows the screen says nothing of the others: the server is asked
	const asked = enabled || network;
	const off = network ? data?.enabled === false : ! enabled;

	useEffect( () => {
		if ( asked ) {
			load();
		}
	}, [ asked, load ] );

	if ( off ) {
		return (
			<Notice status="info" isDismissible={ false }>
				{ __(
					'The journal is off. It records who logged in, which accounts and roles changed, what was installed or updated, and which settings were touched. It writes personal data (a shortened network address, an account name), so it is turned on in the settings file: "journal" => [ "enabled" => true ].',
					'pollora-hornet'
				) }
			</Notice>
		);
	}

	// A filter that changes starts from the first page
	const change = ( setter ) => ( value ) => {
		setter( value );
		setPage( 1 );
	};

	return (
		<div className="hornet-journal">
			<div className="hornet-filters">
				{ network && (
					<SelectControl
						__nextHasNoMarginBottom
						__next40pxDefaultSize
						label={ __( 'Site', 'pollora-hornet' ) }
						value={ site }
						onChange={ change( setSite ) }
						options={ [
							{ value: '0', label: __( 'All sites', 'pollora-hornet' ) },
							...( data?.sites ?? [] ).map( ( one ) => ( { value: String( one.id ), label: one.name } ) ),
						] }
					/>
				) }
				<SelectControl
					__nextHasNoMarginBottom
					__next40pxDefaultSize
					label={ __( 'What', 'pollora-hornet' ) }
					value={ type }
					onChange={ change( setType ) }
					options={ [
						{ value: '', label: __( 'Everything', 'pollora-hornet' ) },
						...( groups ?? data?.types ?? [] ).map( ( group ) => ( { value: `${ group }.`, label: group } ) ),
					] }
				/>
				<SelectControl
					__nextHasNoMarginBottom
					__next40pxDefaultSize
					label={ __( 'From', 'pollora-hornet' ) }
					value={ source }
					onChange={ change( setSource ) }
					options={ [
						{ value: '', label: __( 'Anywhere', 'pollora-hornet' ) },
						...SOURCES.map( ( value ) => ( { value, label: sourceLabel( value ) } ) ),
					] }
				/>
			</div>

			{ error && (
				<Notice status="error" isDismissible={ false }>
					{ error }
				</Notice>
			) }
			{ ! data && ! error && <Spinner /> }
			{ data?.unreadable?.length > 0 && (
				<Notice status="warning" isDismissible={ false }>
					{ sprintf(
						/* translators: %s: addresses of sites */
						__( 'Not read: %s.', 'pollora-hornet' ),
						data.unreadable.join( ', ' )
					) }
				</Notice>
			) }
			{ network && site === '0' && data && data.sites.length > data.read + data.unreadable.length && (
				<Notice status="warning" isDismissible={ false }>
					{ sprintf(
						/* translators: 1: number of sites read, 2: number of sites with a journal */
						__( 'Only %1$d of the %2$d sites with a journal are read together. Choose a site to see another.', 'pollora-hornet' ),
						data.read,
						data.sites.length
					) }
				</Notice>
			) }
			{ data?.capped && data.page === data.pages && (
				<Notice status="warning" isDismissible={ false }>
					{ __( 'Older events are not shown here. Choose a site, or narrow what is shown.', 'pollora-hornet' ) }
				</Notice>
			) }
			{ data && data.events.length === 0 && (
				<p className="hornet-empty">{ __( 'Nothing recorded yet.', 'pollora-hornet' ) }</p>
			) }
			{ data && data.events.length > 0 && (
				<div className="hornet-scroll">
					<table className="widefat striped hornet-table">
						<thead>
							<tr>
								<th>{ __( 'When', 'pollora-hornet' ) }</th>
								{ network && <th>{ __( 'Site', 'pollora-hornet' ) }</th> }
								<th>{ __( 'What', 'pollora-hornet' ) }</th>
								<th>{ __( 'Who', 'pollora-hornet' ) }</th>
								<th>{ __( 'About', 'pollora-hornet' ) }</th>
								<th>{ __( 'From', 'pollora-hornet' ) }</th>
							</tr>
						</thead>
						<tbody>
							{ data.events.map( ( event, index ) => (
								<tr key={ `${ event.at }-${ index }` }>
									<td>{ whenLabel( event.at ) }</td>
									{ network && <td>{ data.sites.find( ( one ) => one.id === event.site )?.name ?? event.site }</td> }
									<td>
										<code>{ event.type }</code>
										{ Object.keys( event.details ?? {} ).length > 0 && (
											<div className="hornet-details-inline">
												{ Object.entries( event.details )
													.map( ( [ key, value ] ) => `${ key }: ${ String( value ) }` )
													.join( ', ' ) }
											</div>
										) }
									</td>
									<td>{ event.actor || '—' }</td>
									<td>{ event.subject || '—' }</td>
									<td>
										{ sourceLabel( event.source ) }
										{ event.ip ? ` · ${ event.ip }` : '' }
									</td>
								</tr>
							) ) }
						</tbody>
					</table>
				</div>
			) }

			{ data && data.pages > 1 && (
				<div className="hornet-pager">
					<Button variant="secondary" disabled={ data.page <= 1 } onClick={ () => setPage( data.page - 1 ) }>
						{ __( 'Previous', 'pollora-hornet' ) }
					</Button>
					<span>
						{ sprintf(
							/* translators: 1: current page, 2: number of pages */
							__( 'Page %1$d of %2$d', 'pollora-hornet' ),
							data.page,
							data.pages
						) }
					</span>
					<Button variant="secondary" disabled={ data.page >= data.pages } onClick={ () => setPage( data.page + 1 ) }>
						{ __( 'Next', 'pollora-hornet' ) }
					</Button>
				</div>
			) }
			{ data && ! network && (
				<p className="description">
					{ sprintf(
						/* translators: %d: number of days */
						_n( 'Kept %d day.', 'Kept %d days.', data.retention_days ?? 0, 'pollora-hornet' ),
						data.retention_days ?? 0
					) }
				</p>
			) }
		</div>
	);
}
